// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func boxRecoveryRefusal(what, why, fix string) error {
	return &sandboxapi.BackendRefusal{Code: sandboxapi.ReasonBackendNotSetUp,
		Backend: sandboxbackend.Box, What: what, Why: why, Fix: fix}
}

// recoverBoxSetup runs before Box setup or launch can use the current config
// and binary set. A restored config replaces the caller's stale in-memory one.
func (a *App) recoverBoxSetup(ctx context.Context, what string) (bool, error) {
	recovered, err := boxsetup.Recover(ctx, boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: a.dataDir()})
	if err != nil {
		return false, boxRecoveryRefusal(what,
			"an interrupted Box setup cannot be recovered safely: "+err.Error(),
			"Keep the recovery journal and current files. Resolve the reported state, then retry setup.")
	}
	if recovered {
		a.Cfg, err = config.LoadFromFile(a.ConfigPath)
		if err != nil {
			return true, boxRecoveryRefusal(what,
				"the config restored from an interrupted Box setup cannot be loaded: "+err.Error(),
				"Repair the restored config, then run Box setup again.")
		}
	}
	return recovered, nil
}
