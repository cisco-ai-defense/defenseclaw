// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package acquire

import (
	"context"
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// ProcessesWithOwnership adds owner IDs to a direct process read.
func (*Local) ProcessesWithOwnership(context.Context) ([]procprobe.Process, int, error) {
	return procprobe.SnapshotWithOwnership()
}

// ProcessesWithOwnership asks for the opt-in projection. A pre-upgrade
// helper still supplies its ordinary process rows.
func (h *Helper) ProcessesWithOwnership(ctx context.Context) ([]procprobe.Process, int, error) {
	rows, skipped, err := h.readProcessTable(ctx, OpProcessesWithOwnership)
	if errors.Is(err, errHelperLacksOp) {
		return h.Processes(ctx)
	}
	return rows, skipped, err
}
