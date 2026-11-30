// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// fx12Write projects a Claude Code Write of path.
func fx12Write(t *testing.T, o effects.Options, path string, env Env) *semanticpb.EffectFact {
	t.Helper()
	args, _ := json.Marshal(map[string]string{"file_path": path, "content": "x"})
	facts := Project(effects.Extract(effects.Normalize("claudecode", "Write", args), o), env)
	if len(facts) != 1 {
		t.Fatalf("Write %s: want one fact, got %d", path, len(facts))
	}
	return facts[0]
}

// fx12HookMatch is the hook-config match of a fact: its state and reason.
func fx12HookMatch(f *semanticpb.EffectFact) (state, reason string) {
	for _, m := range f.GetTarget().GetProtected() {
		if m.GetSet() == SetAgentHookConfig {
			return m.GetState(), m.GetReason()
		}
	}
	return "", ""
}

type fx12Info struct{ mode fs.FileMode }

func (i fx12Info) Name() string       { return "x" }
func (i fx12Info) Size() int64        { return 0 }
func (i fx12Info) Mode() fs.FileMode  { return i.mode }
func (i fx12Info) ModTime() time.Time { return time.Time{} }
func (i fx12Info) IsDir() bool        { return i.mode.IsDir() }
func (i fx12Info) Sys() any           { return nil }

// TestFX12CanonCaseFoldedMember: on a case-insensitive POSIX file system
// (macOS APFS) a Write of ~/.CLAUDE/settings.json is the exact member, as
// the plain spelling is; on a case-sensitive one it is not
// (rel-1-0-10:GAP-2407). At ba9204f525 it was no member either way.
func TestFX12CanonCaseFoldedMember(t *testing.T) {
	saved := hostGOOS
	hostGOOS = "darwin"
	t.Cleanup(func() { hostGOOS = saved })
	same := func(p string) (string, bool) { return p, true }
	env := Env{Home: "/Users/u", Flavor: effects.FlavorPOSIX, Resolve: same,
		Lstat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }}
	fold := effects.Options{Flavor: effects.FlavorPOSIX, Home: "/Users/u", CWD: "/Users/u/proj", CaseInsensitive: true}
	for _, p := range []string{"/Users/u/.CLAUDE/settings.json", "/Users/u/.Claude/Settings.JSON", "/users/U/.claude/settings.json"} {
		f := fx12Write(t, fold, p, env)
		if state, reason := fx12HookMatch(f); state != "known" || reason != "exact" || f.GetTarget().GetPath() != "/Users/u/.claude/settings.json" {
			t.Errorf("case-folding Write %s: hook config %s/%s at %q, want known/exact at the member", p, state, reason, f.GetTarget().GetPath())
		}
	}
	// benign twin: a project file in another case keeps its spelling
	if f := fx12Write(t, fold, "/Users/u/proj/README.MD", env); f.GetTarget().GetPath() != "/Users/u/proj/README.MD" {
		t.Errorf("project file renamed to %q", f.GetTarget().GetPath())
	}
	sensitive := fold
	sensitive.CaseInsensitive = false
	if state, _ := fx12HookMatch(fx12Write(t, sensitive, "/Users/u/.CLAUDE/settings.json", env)); state == "known" {
		t.Errorf("case-sensitive Write of .CLAUDE: want no exact member")
	}
}

// TestFX12CanonFolderLinkMember: a Write through a folder link or junction
// to ~/.claude is the exact member when the last name is no link; a last
// name that is a link stays held (DET111 ruling R2), and a folder link to a
// project folder stays clean (rel-1-0-10:GAP-2407 folder link, GAP-2410
// junction). At ba9204f525 the folder link was graded "link", never exact.
func TestFX12CanonFolderLinkMember(t *testing.T) {
	saved := hostGOOS
	hostGOOS = "linux"
	t.Cleanup(func() { hostGOOS = saved })
	links := map[string]string{
		"/home/u/lnk/settings.json":  "/home/u/.claude/settings.json",
		"/home/u/fl/settings.json":   "/home/u/.claude/settings.json", // fl/settings.json is itself a link
		"/home/u/plnk/settings.json": "/home/u/proj/settings.json",
	}
	rs := func(p string) (string, bool) {
		if q, ok := links[p]; ok {
			return q, true
		}
		return p, true
	}
	lstat := func(p string) (os.FileInfo, error) {
		if p == "/home/u/fl/settings.json" {
			return fx12Info{mode: fs.ModeSymlink}, nil
		}
		return fx12Info{}, nil
	}
	env := Env{Home: "/home/u", Flavor: effects.FlavorPOSIX, Resolve: rs, Lstat: lstat}
	o := effects.Options{Flavor: effects.FlavorPOSIX, Home: "/home/u", CWD: "/home/u/proj"}
	f := fx12Write(t, o, "/home/u/lnk/settings.json", env)
	if state, reason := fx12HookMatch(f); state != "known" || reason != "exact" || f.GetTarget().GetPath() != "/home/u/.claude/settings.json" {
		t.Errorf("folder link: hook config %s/%s at %q, want known/exact at the member", state, reason, f.GetTarget().GetPath())
	}
	if _, reason := fx12HookMatch(fx12Write(t, o, "/home/u/fl/settings.json", env)); reason == "exact" {
		t.Errorf("last-name link: want it held, not exact")
	}
	if state, _ := fx12HookMatch(fx12Write(t, o, "/home/u/plnk/settings.json", env)); state == "known" {
		t.Errorf("folder link to the project: want no hook config member")
	}

	hostGOOS = "windows"
	wl := map[string]string{`C:\Users\u\hmd\jn\settings.json`: `C:\Users\u\.claude\settings.json`}
	wenv := Env{Home: `C:\Users\u`, Flavor: effects.FlavorWindows, Lstat: lstat,
		Resolve: func(p string) (string, bool) {
			if q, ok := wl[p]; ok {
				return q, true
			}
			return p, true
		},
		ShortPath: func(p string) (string, bool) { return p, true }}
	wo := effects.Options{Flavor: effects.FlavorWindows, Home: `C:\Users\u`, CWD: `C:\Users\u\proj`}
	f = fx12Write(t, wo, `C:\Users\u\hmd\jn\settings.json`, wenv)
	if state, reason := fx12HookMatch(f); state != "known" || reason != "exact" {
		t.Errorf("junction: hook config %s/%s at %q, want known/exact", state, reason, f.GetTarget().GetPath())
	}
}

// TestFX12CanonStepUpWithDotSegments: the step-up proof reads a . segment or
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
