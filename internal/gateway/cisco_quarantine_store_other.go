// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && !windows

package gateway

import (
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

func installedAIDQuarantineStore() (agentquarantine.VerifiedDirectiveStore, error) {
	return nil, errors.New("quarantine delivery is unavailable on this operating system")
}

func installedAIDQuarantineReportFiles() (aidQuarantineReportFiles, error) {
	return aidQuarantineReportFiles{}, errors.New("quarantine reporting is unavailable on this operating system")
}
