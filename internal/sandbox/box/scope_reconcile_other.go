//go:build !linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import "errors"

func (r *Runtime) stopRecordScope(rec *record, _ string) (*record, error) {
	updated := *rec
	updated.Phase = "error"
	return &updated, errors.New("box scope: a delegated cgroup v2 is required on this host")
}

// Box is not admitted on hosts without a delegated cgroup v2. Keep records
// held for migration/cleanup without changing their on-disk state here.
func (r *Runtime) reconcileRecordLoad(loaded *recordLoad) {
	for _, rec := range loaded.records {
		if rec.Phase == "ready" || rec.Phase == "creating" || rec.Phase == "uncertain" || rec.ScopeInvocation != "" || rec.ScopeNonce != "" {
			updated := *rec
			if updated.Phase != "uncertain" {
				updated.Phase = "error"
			}
			*rec = updated
			loaded.globalUnavailable()
		}
	}
}
