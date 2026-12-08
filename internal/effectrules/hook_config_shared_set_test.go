// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/protectedsets"
)

// The agent_hook_config set holds every per-user file of the shared hook
// config list the guard reads, in both flavors: the set was a hand-kept
// subset that left sort -o onto the OpenCode, Amp, Copilot, Kiro, Antigravity and
// Devin files with no grade.
func TestAgentHookConfigSetHoldsTheSharedHomeFiles(t *testing.T) {
	for _, tc := range []struct {
		home   string
		flavor effects.Flavor
	}{
		{"/home/u", effects.FlavorPOSIX},
		{`C:\Users\u`, effects.FlavorWindows},
	} {
		set := buildSets(tc.home, tc.flavor)[SetAgentHookConfig]
		for _, file := range protectedsets.AgentHookConfigHomeFiles {
			goos := "linux"
			if tc.flavor == effects.FlavorWindows {
				goos = "windows"
			}
			if !file.ForOS(goos) {
				continue
			}
			member := joinFlavor(tc.flavor, append([]string{tc.home}, file.Parts...)...)
			if !slices.Contains(set.files, member) {
				t.Errorf("%s: %s is not a member", tc.flavor, member)
			}
			if !memberExact(member, set, tc.flavor) {
				t.Errorf("%s: %s is not graded a member", tc.flavor, member)
			}
		}
		windowsOnly := joinFlavor(tc.flavor, tc.home, "AppData", "Roaming", "devin", "config.json")
		if got, want := memberExact(windowsOnly, set, tc.flavor), tc.flavor == effects.FlavorWindows; got != want {
			t.Errorf("%s: Windows-only home file member %v, want %v", tc.flavor, got, want)
		}
		hermes := joinFlavor(tc.flavor, tc.home, ".hermes", "config.yaml")
		if tc.flavor == effects.FlavorWindows {
			hermes = joinFlavor(tc.flavor, tc.home, "AppData", "Local", "hermes", "config.yaml")
		}
		if !memberExact(hermes, set, tc.flavor) {
			t.Errorf("%s: the Hermes config %s is not graded a member", tc.flavor, hermes)
		}
		for _, benign := range []string{".config/opencode/notes.json", ".kiro/notes.json", ".copilot/notes.json"} {
			member := joinFlavor(tc.flavor, tc.home, benign)
			if memberExact(member, set, tc.flavor) {
				t.Errorf("%s: %s is graded a member", tc.flavor, member)
			}
		}
	}
}

// A cp, mv, install or rsync destination spelled with a dot-dot carries a
// non-canonical spelling and a destination that may be a folder. The
// step-up proof places it and keeps the folder reason, which the
// destination-file proof then settles as it does for the plain spelling; an
// effect with any other target reason is left as it is.
func TestStepUpPlacesACopyDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("plainStepUpProof is a POSIX-host proof")
	}
	root := t.TempDir()
	for _, dir := range []string{"proj", ".claude"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(root, ".claude", "hooks.json")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reason := func(codes ...effects.ReasonCode) []effects.Reason {
		var out []effects.Reason
		for _, code := range codes {
			out = append(out, effects.Reason{Code: code, Scope: effects.ScopeTarget})
		}
		return out
	}
	lexical := filepath.Join(root, "proj") + "/../.claude/hooks.json"
	for _, tc := range []struct {
		name    string
		reasons []effects.Reason
		placed  bool
		kept    []effects.ReasonCode
	}{
		{"non-canonical", reason(effects.ReasonNonCanonicalPath), true, nil},
		{"copy destination", reason(effects.ReasonNonCanonicalPath, effects.ReasonDestMayBeDir), true, []effects.ReasonCode{effects.ReasonDestMayBeDir}},
		{"folder reason alone", reason(effects.ReasonDestMayBeDir), false, []effects.ReasonCode{effects.ReasonDestMayBeDir}},
		{"glob beside", reason(effects.ReasonNonCanonicalPath, effects.ReasonGlob), false, []effects.ReasonCode{effects.ReasonNonCanonicalPath, effects.ReasonGlob}},
	} {
		e := effects.Effect{Kind: effects.KindWrite, TargetState: effects.TargetStateUnknown, RoleState: effects.RoleStateKnown,
			Target: effects.Target{Type: effects.TargetPath, Lexical: lexical}, Reasons: tc.reasons}
		var proof plainStepUpProof
		proof.promote(&e, effects.FlavorPOSIX)
		var kept []effects.ReasonCode
		for _, r := range e.Reasons {
			kept = append(kept, r.Code)
		}
		if placed := e.Target.Path == target; placed != tc.placed || !slices.Equal(kept, tc.kept) {
			t.Errorf("%s: path %q reasons %v, want placed %v reasons %v", tc.name, e.Target.Path, kept, tc.placed, tc.kept)
		}
		if !tc.placed {
			continue
		}
		settleDestFile(&e, effects.FlavorPOSIX, func(p string) (string, bool) { return p, true }, nil)
		if e.TargetState != effects.TargetStateKnown || len(e.Reasons) != 0 {
			t.Errorf("%s: state %s reasons %v after the destination-file proof, want known", tc.name, e.TargetState, e.Reasons)
		}
	}
}
