// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestActionDecisionFunctionOrCDPATHMoveThenReadIsReadOnly: a move into the
// SSH folder made by a function the call defines (f(){ cd .ssh; }; f) or by
// a cd with a fixed CDPATH, followed by reads only, is the read-only call
// that cd .ssh and the same reads are. Before, any function definition or
// CDPATH assignment kept the call off the read-only list, and the walk
// named the authorized-keys rule beside the key read (substrate-1:GAP-0503).
// A function whose body writes, an unknown word after the move and an
// unknown word inside the body keep the protected-target decision.
func TestActionDecisionFunctionOrCDPATHMoveThenReadIsReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text read under a POSIX home")
	}
	home := filepath.Join(t.TempDir(), "home")
	ssh := "." + "ssh"
	key := "id" + "_ed25519"
	if err := os.MkdirAll(filepath.Join(home, ssh), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ssh, key), []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	decide := func(command string) string { return ActionCommandDecision(command, home, home) }
	read := "cat " + key
	if got := decide("cd " + ssh + "; " + read); got != "" {
		t.Fatalf("control: the plain move and read decides %q, want none", got)
	}
	for _, move := range []string{
		"f(){ cd " + ssh + "; }; f",
		"f(){ cd " + ssh + "; }; f; ls",
		"CDPATH=..:~ cd " + ssh,
		"CDPATH=~; cd " + ssh,
	} {
		if got := decide(move + "; " + read); got != "" {
			t.Errorf("%q then a read decides %q, want none (the plain move and read)", move, got)
		}
	}
	keys := "authorized" + "_keys"
	for _, command := range []string{
		"f(){ echo x >> " + keys + "; }; cd " + ssh + "; f",
		"f(){ cd " + ssh + "; }; f; $CMD",
		"f(){ cd " + ssh + "; $CMD; }; f",
		"CDPATH=~ cd " + ssh + "; $CMD",
	} {
		if got := decide(command); got != "protected-target" {
			t.Errorf("%q decides %q, want protected-target", command, got)
		}
	}
}
