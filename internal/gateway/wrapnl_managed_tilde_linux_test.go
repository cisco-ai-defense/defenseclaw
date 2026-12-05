// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gateway

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestChkWrapNL5ManagedUnresolvedTildeNeedsLocalAuthority(t *testing.T) {
	name := fmt.Sprintf("dcwnl5missing%d", time.Now().UnixNano())
	if _, err := user.Lookup(name); err == nil {
		t.Fatal("test account exists")
	}
	cwd, home := "/home", "/home/alice"
	if _, err := os.Lstat(filepath.Join(cwd, "~"+name)); !os.IsNotExist(err) {
		t.Fatalf("literal prefix exists or unknown: %v", err)
	}
	input := actionfacts.Input{Tool: "Bash", Command: "truncate -s0 ~" + name + "/../alice/proj/notes.txt", CWD: cwd, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX}
	facts := actionfacts.Analyze(input)
	if !otherHomeTildeReleaseParity(trustedActionRequest{Input: input}, facts) {
		t.Fatal("local control does not retain release parity")
	}
	if otherHomeTildeReleaseParity(trustedActionRequest{Input: input, ProtectedHomeHook: true}, facts) {
		t.Fatal("protected-home hook used gateway-local release parity")
	}
	if otherHomeTildeReleaseParity(trustedActionRequest{Input: input, SkipLocalFilesystemResolution: true}, facts) {
		t.Fatal("sandbox guest used gateway-local absence")
	}
	wrapped := input
	wrapped.Command = "chrt -i 0 truncate -s0 ~" + name + "/../alice/.claude/settings.json"
	if !otherHomeTildeReleaseParity(trustedActionRequest{Input: wrapped, ManagedInstall: true}, actionfacts.Analyze(wrapped)) {
		t.Fatal("unresolved managed wrapper was promoted by a hypothetical protected suffix")
	}
	for _, placement := range []accountPlacement{accountUnknown, accountFound} {
		memo := &accountLookupMemo{values: map[string]accountLookupResult{name: {placement: placement}}}
		if otherHomeTildeReleaseParity(trustedActionRequest{Input: wrapped, ManagedInstall: true, accountLookup: memo}, actionfacts.Analyze(wrapped)) {
			t.Errorf("uncertain or found account placement %d released a protected wrapper", placement)
		}
	}
}
