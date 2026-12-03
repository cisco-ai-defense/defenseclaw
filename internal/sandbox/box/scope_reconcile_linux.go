//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"time"
)

// reconcileRecordLoad runs before a load is published. A previous daemon's ready
// or creating record must never be served as ready until its entire cgroup
// has been stopped and the helper capability revoked. An uncertain stop
// keeps every name unavailable rather than routing it to another backend.
func (r *Runtime) reconcileRecordLoad(loaded *recordLoad) {
	for _, rec := range loaded.records {
		if rec.ScopeInvocation == "" && rec.ScopeNonce == "" && rec.Phase != "ready" && rec.Phase != "creating" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := r.scopeStopper(ctx, rec.ID, rec.ScopeNonce, rec.ScopeInvocation)
		cancel()
		if err == nil {
			err = r.revokeSecretSession(rec.ID)
		}
		updated := *rec
		updated.Phase = "error"
		if err == nil {
			updated.ScopeInvocation = ""
			updated.ScopeNonce = ""
			err = r.store.save(&updated)
		}
		if err != nil {
			loaded.unavailable = true
			r.logf("box runtime: recovered scope could not be reconciled for %s", rec.Name)
		}
		// In memory, no recovered record can be served as ready even when
		// the durable update failed. The old record remains held for retry.
		*rec = updated
	}
}
