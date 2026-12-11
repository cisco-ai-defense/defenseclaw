// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !race

package gateway

// wrapNLRaceSubset trims the wrapper rows of the slowest wrapnl write-reading
// tables under the race detector: there they check the shared state's locking
// on a few rows, and the plain run checks every row's answer. Under -race on
// a 4-core runner TestUnresolvedOtherHomeTildeNestedFolderDoubt took 1035 s
// at full size, past the 720 s race shard cap.
const wrapNLRaceSubset = false
