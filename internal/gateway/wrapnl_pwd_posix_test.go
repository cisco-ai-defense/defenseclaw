// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func TestUnknownParentPWDChildReadingCannotInventCredentialAlias(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	parent := filepath.Join(home, "parent")
	child := filepath.Join(home, "child")
	for _, dir := range []string{parent, filepath.Join(child, ".aws"), filepath.Join(child, "prefix", "dev")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(child, ".aws", "credentials"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(child, ".aws"), filepath.Join(child, "prefix", "dev", "null")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, false, home)
	command := "runuser -u root -- env -C " + child + " cat prefix/$( pwd )/credentials"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for route, got := range wrapNLDecisions(handlers, pack.managed, parent, command) {
			if got != "allow NONE " {
				t.Errorf("%s %s: substituted operand invented a finding or block: %q", pack.name, route, got)
			}
		}
	}
}

func TestUnrelatedStartupFunctionLeavesParentPwdKnown(t *testing.T) {
	cwd := t.TempDir()
	request := trustedActionRequest{Input: actionfacts.Input{Tool: "Bash", Command: "runuser -u root -- env -C " + cwd + " cat $(pwd)/notes.txt", CWD: cwd, ActiveHome: cwd, DialectHint: actionfacts.DialectPOSIX}}
	startup := hookpaths.ShellStartup{Functions: []string{"unrelated"}}
	request.ShellStartup = &startup
	twin, ok, unknown := wrapperRaiseOnlyTwinRequest(request)
	if !ok || unknown || strings.Contains(twin.Input.Command, "$(pwd)") {
		t.Fatalf("unrelated startup function made pwd unknown: %+v, %t, %t", twin.Input, ok, unknown)
	}
}
