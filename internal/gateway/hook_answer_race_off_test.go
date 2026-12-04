// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package gateway

import (
	"testing"
	"time"
)

const hookAnswerRaceBuild = false

// coverScanBudgetScale multiplies the production deadline in a plain build
// with coverage counters only (go test -cover, the Linux Go Gateway Coverage
// shards of CI): every covered block then updates an atomic counter, which
// made the package's tests 1.4x to 2.1x slower on 4 cores (CI-FAST2 exp2) and
// ran the 6 MB attachment of TestFnvOpenClawLargeAttachmentStaysInTheScanBudget
// past the 200 ms deadline (504 at 186 ms of a loaded run, CI-FAST2 exp5).
// A plain build without -cover (native Windows and macOS CI, gates) keeps the
// production deadline. testing.CoverMode is known only once the tests run, so
// the scales are functions.
func coverScanBudgetScale() time.Duration {
	if testing.CoverMode() != "" {
		return 3
	}
	return 1
}

// raceScanBudgetScale multiplies the 200 ms inspect scan deadline
// (inspectScanTimeout) of the gap0437Server tests (rel-1-0-10:GAP-1472). The
// race detector makes the scan worker about 5.6x slower (all FiveTiers rows x
// 5 packs on dc-build-2: plain p99 26 ms, max 55 ms; race p99 116-137 ms, the
// slowest row 235-282 ms per call), so the -race FiveTiers run missed the
// deadline on rows the product answers well inside it. A plain build keeps
// the production deadline (scale 1) on every row, so a slower product still
// fails there; no row is skipped under either build (coverScanBudgetScale
// for a -cover build).
func raceScanBudgetScale() time.Duration { return coverScanBudgetScale() }

// raceLargeAttachmentScale multiplies the 200 ms inspect scan deadline of
// TestFnvOpenClawLargeAttachmentStaysInTheScanBudget (GAP-0338). The race
// detector makes that request about 10x slower (the whole 4 MB / 6 MB request
// on dc-build-2: plain 0.23-0.38 s, race 2.7-3.6 s), more than
// raceScanBudgetScale covers (5/5 red under -race at 800 ms), so the race leg
// gets 10 s. A plain build keeps the production deadline (scale 1;
// coverScanBudgetScale for a -cover build).
func raceLargeAttachmentScale() time.Duration { return coverScanBudgetScale() }
