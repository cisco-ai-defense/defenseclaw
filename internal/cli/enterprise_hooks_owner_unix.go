// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
	"github.com/defenseclaw/defenseclaw/internal/gateway"
)

// Machine owner re-resolution. Each
// enumerator cycle, after it published the targets manifest, checks whether
// the machine owner the enrolled accounts and their groups select now
// differs from the applied one (or a provisional decision is due for its
// retry). It never applies anything: it writes owner-reselect beside the
// manifest, which the apply trigger watches, and the lifecycle decides
// again and applies a changed owner through its transaction. With
// guardrail.profile_selection strictest or no overlay the check returns at
// once: it reads nothing, builds no matcher and starts nothing.

// OwnerReselectSignalName is the file the enumerator writes beside the
// targets manifest to wake the apply trigger for a machine owner change.
const OwnerReselectSignalName = "owner-reselect"

// Seams for tests.
var (
	enterpriseHooksOwnerStore = func() (*enterprisebundle.Store, error) {
		return enterprisebundle.StoreFor(runtime.GOOS)
	}
	enterpriseHooksOwnerMatcher     enterpriseowner.MatcherFactory = gateway.NewMachineOwnerMatcher
	enterpriseHooksOwnerNow                                        = time.Now
	enterpriseHooksOwnerWriteSignal                                = func(path string, data []byte) error {
		return configwrite.WriteFileDurable(path, data, 0o600)
	}
)

// ownerReselectSignal is the content of owner-reselect: why the enumerator
// asked. The lifecycle decides again from the facts; it does not trust this.
type ownerReselectSignal struct {
	RequestedAt      string `json:"requested_at"`
	PopulationDigest string `json:"population_digest"`
	Reason           string `json:"reason"`
}

// enterpriseHooksOwnerCheck runs after a cycle published manifest (the
// enrolled accounts) for the config current. It reports whether it asked
// the lifecycle to decide the owner again.
func enterpriseHooksOwnerCheck(ctx context.Context, stderr io.Writer, current *config.Config, manifestPath string, manifest enterprisehooks.Manifest) bool {
	if !enterpriseowner.Enabled(current) {
		return false
	}
	store, err := enterpriseHooksOwnerStore()
	if err != nil {
		return false
	}
	st, err := store.LoadState()
	if err != nil || st.Current == nil {
		// No current bundle: the next bundle apply decides the owner.
		return false
	}
	applied, err := store.LoadOwnerState()
	if err != nil {
		fmt.Fprintf(stderr, "[hook-enumerator] warn: the machine owner record cannot be read: %v\n", err)
		applied = nil
	}
	accounts := enterpriseowner.ManifestAccounts(manifest)
	now := enterpriseHooksOwnerNow()
	digest := enterpriseowner.PopulationDigest(accounts)
	matcher, err := enterpriseHooksOwnerMatcher(current)
	if err != nil {
		matcher = nil
	}
	decision := enterpriseowner.Resolve(ctx, enterpriseowner.Input{
		Config: current, Bundle: st.Current, Population: accounts, PopulationKnown: true, Matcher: matcher,
		Previous: applied, Now: now, Reason: enterprisebundle.OwnerReasonOwnerChange,
	})
	if applied.Names(st.Current) && applied.Retry != nil && !enterpriseowner.RetryDue(applied, now) &&
		digest == applied.PopulationDigest && decision.SameOwner(applied) {
		// Backoff suppresses a repeated uncertain decision, but a newly
		// proven higher owner must be applied at this check.
		return false
	}
	reason := ""
	switch {
	case !applied.Names(st.Current):
		reason = "no_decision"
	case !decision.SameOwner(applied):
		reason = "owner_changed"
	case applied.Provisional && enterpriseowner.RetryDue(applied, now):
		reason = "provisional_retry"
	case digest != applied.PopulationDigest:
		reason = "population_changed"
	default:
		return false
	}
	data, err := json.Marshal(ownerReselectSignal{RequestedAt: now.UTC().Format(time.RFC3339Nano), PopulationDigest: digest, Reason: reason})
	if err != nil {
		return false
	}
	signal := filepath.Join(filepath.Dir(manifestPath), OwnerReselectSignalName)
	if err := enterpriseHooksOwnerWriteSignal(signal, append(data, '\n')); err != nil {
		fmt.Fprintf(stderr, "[hook-enumerator] warn: could not ask the lifecycle to decide the machine owner again: %v\n", err)
		return false
	}
	fmt.Fprintf(stderr, "[hook-enumerator] machine owner: %s; the apply trigger decides it again\n", reason)
	return true
}
