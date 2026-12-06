// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// GAP-2379: `defenseclaw-gateway version` prints the version like --version.
func TestVersionSubcommandPrintsTheVersion(t *testing.T) {
	var out bytes.Buffer
	versionCmd.SetOut(&out)
	t.Cleanup(func() { versionCmd.SetOut(nil) })
	if err := versionCmd.RunE(versionCmd, nil); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, " version "+rootCmd.Version+" (commit=") || !strings.HasSuffix(got, ")\n") {
		t.Fatalf("version output = %q", got)
	}
	found, _, err := rootCmd.Find([]string{"version"})
	if err != nil || found != versionCmd {
		t.Fatalf("root has no version command: %v", err)
	}
}

// The version command reads no DefenseClaw state, so on a managed computer it
// prints the version like --version instead of the refusal for a command with
// no per-user gateway to check.
func TestVersionCommandSkipsTheDaemonBootstrap(t *testing.T) {
	if !skipsDaemonBootstrap(versionCmd) {
		t.Fatal("version loads the config and registers a process: on a managed computer it is refused")
	}
}

// GAP-2405: the managed launcher's help lists -v, --version, so -v and the
// version command run there like --version.
func TestLauncherOffersTheVersionForms(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"-v"}, {"version"}} {
		if !launcherOffers(args) {
			t.Errorf("launcherOffers(%v) = false", args)
		}
	}
	for _, args := range [][]string{{"-v", "status"}, {"version", "extra"}} {
		if launcherOffers(args) {
			t.Errorf("launcherOffers(%v) = true; only the bare forms are offered", args)
		}
	}
}
