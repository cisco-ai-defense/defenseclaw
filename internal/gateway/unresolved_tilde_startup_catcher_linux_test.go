// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gateway

import (
	"fmt"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func TestPre5ShellStartupCannotReleaseUnresolvedTildeWriter(t *testing.T) {
	name := fmt.Sprintf("dcpre5missing%d", time.Now().UnixNano())
	memo := &accountLookupMemo{values: map[string]accountLookupResult{name: {placement: accountLocalMiss}}}
	input := actionfacts.Input{Tool: "Bash", Command: "truncate -s0 ~" + name + "/../alice/proj/notes.txt", CWD: "/home", ActiveHome: "/home/alice", DialectHint: actionfacts.DialectPOSIX}
	if !otherHomeTildeReleaseParity(trustedActionRequest{Input: input, accountLookup: memo}, actionfacts.Analyze(input)) {
		t.Fatal("local control lacks release parity")
	}
	startup := hookpaths.ShellStartup{Functions: []string{"truncate"}, Other: true}
	if otherHomeTildeReleaseParity(trustedActionRequest{Input: input, ShellStartup: &startup, accountLookup: memo}, actionfacts.Analyze(input)) {
		t.Fatal("exported writer shadow released a protected unresolved tilde")
	}
}
