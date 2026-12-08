// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func boxRecoveryRefusal(what, why, fix string) error {
	return &sandboxapi.BackendRefusal{Code: sandboxapi.ReasonBackendNotSetUp,
		Backend: sandboxbackend.Box, What: what, Why: why, Fix: fix}
}

func boxRecoveryDetail(err error) string {
	detail := err.Error()
	for {
		prior := detail
		detail = strings.TrimPrefix(strings.TrimPrefix(detail, "box setup: "), "configwrite: ")
		if detail == prior {
			return strings.TrimSuffix(detail, ".")
		}
	}
}

// recoverBoxSetup runs before Box setup or launch can use the current config
// and binary set. A restored config replaces the caller's stale in-memory one.
func (a *App) recoverBoxSetup(ctx context.Context, what string) (bool, error) {
	recovered, err := boxsetup.Recover(ctx, boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: a.dataDir()})
	if err != nil {
		if boxsetup.RetryableRecoveryError(err) {
			return false, boxRecoveryRefusal(what,
				"another config writer or an interrupted request prevented Box recovery",
				"Retry the command after the config writer finishes.")
		}
		return false, boxRecoveryRefusal(what,
			"an interrupted Box setup could not be recovered safely",
			"Recovery detail: "+boxRecoveryDetail(err)+". Review the current config and Box recovery journal under the sandbox data directory. To keep the current files, run `defenseclaw sandbox setup --backend box --discard-recovery`, then run setup with `--install`.")
	}
	if recovered {
		a.Cfg, err = config.LoadFromFile(a.ConfigPath)
		if err != nil {
			return true, boxRecoveryRefusal(what,
				"the config restored from an interrupted Box setup cannot be loaded",
				"Repair the restored config, then run `defenseclaw sandbox setup --backend box --install`.")
		}
	}
	return recovered, nil
}

// boxRunsRegistered reports whether this build registers a Box runtime. It
// is a variable so tests can exercise the run path a registered Box takes.
var boxRunsRegistered = func(cfg *config.Config) bool {
	return slices.Contains(sandboxapi.SetUpBackends(cfg), sandboxbackend.Box)
}

// boxRequestAccess is the organization's contact for a Box refusal.
func boxRequestAccess(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return cfg.Sandbox.Admin.RequestAccess
}
