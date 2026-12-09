// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"context"
	"fmt"
	"reflect"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// Machine owner selection on Linux and macOS.
//
// A signed bundle whose config.yaml sets guardrail.profile_selection:
// priority and lists enterprise.owner_selection overlays gives the machine
// the machine-level settings of its owner: the highest-ranked profile among
// the accounts the guardian's targets manifest enrolls
// (internal/enterpriseowner). The owner is decided
//
//   - at each bundle apply, for the new bundle: its config is config.yaml
//     with the owner's overlay, applied, verified and rolled back by the
//     bundle transaction as any bundle config; the decision is recorded
//     pending (owner-state.json) and becomes current with the bundle;
//   - at each ensure of the current bundle in bundle mode (the apply
//     trigger, which the hook enumerator wakes when it sees another owner,
//     and `enterprise owner reselect`): an owner that differs is applied by
//     the same ensure transaction (reason owner_change) and recorded once
//     the deployment committed; a failed apply keeps the previous owner.
//
// A run whose current bundle lists no overlay reads no manifest, resolves
// nothing and starts nothing.

// Result codes of machine owner selection.
const (
	// codeOwnerProvisional warns that the owner was decided while the
	// directory could not answer for every enrolled account.
	codeOwnerProvisional = "owner_provisional"
	// codeOwnerApplyFailed warns that an owner change was not applied: the
	// previous owner and its machine settings stay.
	codeOwnerApplyFailed = "owner_apply_failed"
	// codeOwnerStateUnreadable warns that owner-state.json or the targets
	// manifest could not be read: the decision keeps the current owner.
	codeOwnerStateUnreadable = "owner_state_unreadable"
)

// ownerRun is the owner decision a run applies.
type ownerRun struct {
	decision, previous *enterprisebundle.OwnerState
	// configSHA is the SHA-256 of the effective config it installs.
	configSHA string
	// bundleApply is set for the owner of a new bundle (recorded pending,
	// committed by the bundle's confirm); otherwise it is an owner change of
	// the current bundle, recorded once the deployment holds configSHA.
	bundleApply bool
	settled     bool
}

// changed reports whether the run changes the machine settings or the
// provisional state of the owner.
func (o *ownerRun) changed() bool {
	return o != nil && !o.decision.SameOwner(o.previous)
}

// ownerPopulation is the enrolled population of the targets manifest.
func (e *Env) ownerPopulation() ([]enterpriseowner.Account, bool, error) {
	return enterpriseowner.EnrolledAccounts(e.P(e.Layout.ManifestPath), enterprisehooks.LoadStandaloneManifest)
}

// decideOwner resolves the owner of cfg, the config.yaml of the bundle ref
// names, against the committed decision.
func (l *lifecycle) decideOwner(ctx context.Context, store *enterprisebundle.Store, cfg *config.Config, ref *enterprisebundle.Ref, reason string) (decision, previous *enterprisebundle.OwnerState, decisionErr error) {
	env, r := l.env, l.result
	previous, err := store.LoadOwnerState()
	if err != nil {
		return nil, nil, fmt.Errorf("machine owner record cannot be read: %w", err)
	}
	accounts, known, err := env.ownerPopulation()
	if err != nil {
		r.AddWarning(codeOwnerStateUnreadable, "the enrolled accounts cannot be read from the guardian targets manifest, so the current machine owner is kept: "+boundedOwnerDetail(err.Error()))
	}
	var matcher enterpriseowner.Matcher
	if env.OwnerMatcher != nil {
		if matcher, err = env.OwnerMatcher(cfg); err != nil {
			r.AddWarning(codeOwnerStateUnreadable, "the profile assignments cannot be matched, so the current machine owner is kept: "+boundedOwnerDetail(err.Error()))
			matcher = nil
		}
	}
	decision = enterpriseowner.Resolve(ctx, enterpriseowner.Input{
		Config: cfg, Bundle: ref, Population: accounts, PopulationKnown: known, Matcher: matcher,
		Previous: previous, Now: env.Now(), Reason: reason,
	})
	if decision.Provisional {
		r.AddWarning(codeOwnerProvisional, fmt.Sprintf(
			"the machine owner %s is provisional: the directory did not answer for %d of %d enrolled accounts; the decision is retried and never lowers the machine settings",
			ownerName(decision.Owner), decision.Uncertain, decision.Enrolled))
	}
	return decision, previous, nil
}

// ownerName is a profile key as status and messages print it.
func ownerName(profile string) string {
	if profile == "" {
		return "(default policy)"
	}
	return profile
}

func boundedOwnerDetail(text string) string {
	if len(text) > 256 {
		return text[:256] + "..."
	}
	return text
}

// ownerChangeFor is the effective config of the current bundle (ref) with
// a machine owner that differs from the committed one, or nil when the
// owner stays (or the bundle lists no overlay). An unchanged owner whose
// counts or retry changed is recorded at once: its config is unchanged.
func (l *lifecycle) ownerChangeFor(ctx context.Context, store *enterprisebundle.Store, ref *enterprisebundle.Ref) []byte {
	env := l.env
	b, err := store.ReadVersion(ref)
	if err != nil {
		return nil
	}
	if keys, err := enterprisebundle.OwnerOverlayKeys(b); err != nil || len(keys) == 0 {
		return nil
	}
	root := env.bundleVersionDir(ref.Dir)
	cfg, _, err := enterprisebundle.LoadConfigForDeviceLayout(b, store.VersionDir(ref.Dir), env.GOOS, enterprisebundle.DeviceLayoutFromManaged(env.Layout))
	if err != nil || !enterpriseowner.Enabled(cfg) {
		return nil
	}
	reason := enterprisebundle.OwnerReasonOwnerChange
	if l.opts.Reason == OwnerReselectReason {
		reason = enterprisebundle.OwnerReasonReselect
	}
	decision, previous, err := l.decideOwner(ctx, store, cfg, ref, reason)
	if err != nil {
		l.result.AddWarning(codeOwnerStateUnreadable, err.Error())
		return nil
	}
	if previous.Names(ref) && decision.PopulationDigest == "" && decision.SameOwner(previous) {
		// An unreadable enrollment manifest proves no population change.
		// Keep the last known counts, digest and retry timer with the owner.
		return nil
	}
	if reason != enterprisebundle.OwnerReasonReselect && previous.Names(ref) && previous.Retry != nil &&
		!enterpriseowner.RetryDue(previous, env.Now()) && decision.PopulationDigest == previous.PopulationDigest &&
		decision.SameOwner(previous) {
		// Keep the retry timer when uncertainty is unchanged. The directory
		// was still checked so a newly proven higher owner is never delayed.
		return nil
	}
	if previous.Names(ref) && decision.SameOwner(previous) {
		if decision.PopulationDigest != previous.PopulationDigest || decision.Uncertain != previous.Uncertain ||
			!reflect.DeepEqual(decision.Retry, previous.Retry) || reason == enterprisebundle.OwnerReasonReselect {
			if err := store.SaveOwnerState(decision); err != nil {
				l.result.AddWarning(codeOwnerStateUnreadable, "could not record the machine owner decision: "+err.Error())
			}
		}
		return nil
	}
	eff, err := enterprisebundle.WithOwnerOverlay(b, decision.Overlay)
	if err != nil {
		l.result.AddWarning(codeOwnerApplyFailed, fmt.Sprintf("the machine owner %s cannot be applied, so %s stays: %s",
			ownerName(decision.Owner), ownerName(ownerOf(previous)), boundedOwnerDetail(err.Error())))
		l.recordOwnerChange(decision, previous, enterprisestatus.ChangeFailed, string(enterprisebundle.CodeOverlayRefused))
		return nil
	}
	rendered, err := enterprisebundle.RenderConfig(eff, root)
	if err != nil {
		return nil
	}
	l.owner = &ownerRun{decision: decision, previous: previous, configSHA: sha256Bytes(rendered)}
	return rendered
}

func ownerOf(st *enterprisebundle.OwnerState) string {
	if st == nil {
		return ""
	}
	return st.Owner
}

// OwnerReselectReason is the --reason of `enterprise owner reselect`.
const OwnerReselectReason = "owner_reselect"

// finishOwnerChange records an owner change of the current bundle once
// this run's ensure committed its config, and reports one that did not.
func (l *lifecycle) finishOwnerChange() {
	o := l.owner
	if o == nil || o.bundleApply || o.settled {
		return
	}
	o.settled = true
	env, r := l.env, l.result
	if l.pathTriggerLateWait {
		// The debounced apply trigger runs again and decides again.
		return
	}
	record, _ := env.loadDeployment()
	committed := record != nil && record.ConfigSHA256 == o.configSHA && len(r.Errors) == 0
	if !committed {
		r.AddWarning(codeOwnerApplyFailed, fmt.Sprintf("the machine owner change to %s was not applied, so %s and its machine settings stay",
			ownerName(o.decision.Owner), ownerName(ownerOf(o.previous))))
		l.recordOwnerChange(o.decision, o.previous, enterprisestatus.ChangeFailed, codeOwnerApplyFailed)
		return
	}
	if err := env.bundleStore().SaveOwnerState(o.decision); err != nil {
		r.AddWarning(codeOwnerStateUnreadable, "the machine owner change is applied but could not be recorded; the next run decides it again: "+err.Error())
		return
	}
	l.recordOwnerOutcome(o)
}

// finishBundleOwner reports the owner of a bundle this run confirmed (the
// confirm made its pending decision current).
func (l *lifecycle) finishBundleOwner() {
	o := l.owner
	if o == nil || !o.bundleApply || o.settled {
		return
	}
	o.settled = true
	l.recordOwnerOutcome(o)
}

// recordOwnerOutcome records an applied owner decision that changed the
// machine settings, or that is provisional.
func (l *lifecycle) recordOwnerOutcome(o *ownerRun) {
	if o.changed() {
		l.recordOwnerChange(o.decision, o.previous, enterprisestatus.ChangeApplied, "")
	}
}

// recordOwnerChange writes the owner change event the gateway reports
// (config.machine_owner.changed, config.machine_owner.provisional or
// config.machine_owner.change_failed). It names profile and overlay keys,
// never an account.
func (l *lifecycle) recordOwnerChange(decision, previous *enterprisebundle.OwnerState, outcome, code string) {
	if l.env.Geteuid() != 0 || decision == nil {
		return
	}
	action := enterprisestatus.ChangeActionOwnerChange
	if outcome == enterprisestatus.ChangeApplied && decision.Provisional {
		action = enterprisestatus.ChangeActionOwnerProvisional
	}
	ev := enterprisestatus.NewChangeEvent(enterprisestatus.ChangeKindMachineOwner, action, outcome, code)
	ev.OwnerProfile, ev.PreviousOwnerProfile, ev.OwnerOverlay = decision.Owner, ownerOf(previous), decision.Overlay
	ev.OwnerReason, ev.OwnerProvisional = decision.Reason, decision.Provisional
	if err := l.env.RecordChange(ev); err != nil {
		l.result.AddWarning(codeChangeUnrecorded, "the machine owner change could not be recorded for the audit log: "+err.Error())
	}
}
