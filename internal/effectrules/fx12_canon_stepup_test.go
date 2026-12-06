// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package effectrules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// TestFX12CanonStepUpWithDotSegments (POSIX only: the step-up proof is the
// POSIX one; Win32 collapses .. by name): the step-up proof reads a . segment or
// a repeated slash beside a .. (both name the same folder whatever the
// links are), so the file tool's .. spelling of ~/.claude/settings.json is
// the member when every folder before the step is a real folder.
func TestFX12CanonStepUpWithDotSegments(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	member := filepath.Join(home, ".claude", "settings.json")
	env := Env{Home: home, Flavor: effects.FlavorPOSIX, Resolve: func(p string) (string, bool) { return p, true }}
	o := effects.Options{Flavor: effects.FlavorPOSIX, Home: home, CWD: filepath.Join(home, ".claude")}
	for _, p := range []string{
		home + "/.claude/../.claude/settings.json",
		home + "/.claude/./../.claude/settings.json",
		home + "/.claude//../.claude/settings.json",
		"../.claude/settings.json",
	} {
		f := fx12Write(t, o, p, env)
		if state, reason := fx12HookMatch(f); state != "known" || reason != "exact" || f.GetTarget().GetPath() != member {
			t.Errorf("Write %s: hook config %s/%s at %q, want known/exact at %s", p, state, reason, f.GetTarget().GetPath(), member)
		}
	}
}
