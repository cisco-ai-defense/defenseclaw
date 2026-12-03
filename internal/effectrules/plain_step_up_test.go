// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func TestPlainStepUpNeedsRealDirectoryAtEveryDepth(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("plainStepUpProof is a POSIX-host proof (promote returns on a Windows host) and place reads POSIX absolute paths; a Windows temp folder is a drive path")
	}
	root := t.TempDir()
	plain := filepath.Join(root, "plain")
	outside := filepath.Join(root, "outside", "child")
	for _, dir := range []string{plain, outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(root, "root-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "broken")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(root, "file-link")); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ operand, want string }{
		"plain":     {plain + "/..", root},
		"link":      {filepath.Join(root, "link") + "/..", filepath.Dir(outside)},
		"root-link": {filepath.Join(root, "root-link") + "/..", "/"},
		"missing":   {filepath.Join(root, "missing") + "/..", ""},
		"broken":    {filepath.Join(root, "broken") + "/..", ""},
		"file-link": {filepath.Join(root, "file-link") + "/..", ""},
	} {
		p := plainStepUpProof{checked: make(map[string]bool)}
		got, ok := p.place(test.operand)
		if test.want != "" && (!ok || got != test.want) {
			t.Errorf("%s: got %q known=%v, want %q", name, got, ok, test.want)
		}
		if test.want == "" && ok {
			t.Errorf("%s: unproved step up became known", name)
		}
	}
	deep := root
	for i := 0; i < 40; i++ {
		deep = filepath.Join(deep, "d")
		if err := os.MkdirAll(deep, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := plainStepUpProof{checked: make(map[string]bool)}
	if got, ok := p.place(deep + "/.."); !ok || got != filepath.Dir(deep) || len(p.checked) <= 32 {
		t.Errorf("deep: path=%q known=%v checked=%d, want plain parent after checking every ancestor", got, ok, len(p.checked))
	}
}

func TestPlainStepUpLinkedWalkHasBoundedWork(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path proof")
	}
	deep := t.TempDir()
	for i := 0; i < 400; i++ {
		deep = filepath.Join(deep, "d")
		if err := os.Mkdir(deep, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("..", filepath.Join(deep, "lup")); err != nil {
		t.Fatal(err)
	}
	limit := 40
	if runtime.GOOS == "darwin" {
		limit = 32
	}
	p := plainStepUpProof{}
	raw := deep + strings.Repeat("/lup/d/../d", limit)
	if got, ok := p.place(raw); !ok || got != deep {
		t.Fatalf("%d linked parent steps: got %q known=%v, want %q", limit, got, ok, deep)
	}
	if p.prefixChecks > 4*(400+limit) {
		t.Fatalf("linked walk revisited %d prefixes, want bounded work", p.prefixChecks)
	}
	tooMany := plainStepUpProof{}
	if _, ok := tooMany.place(deep + strings.Repeat("/lup/d/../d", limit+1)); ok {
		t.Fatalf("%d linked parent steps exceeded the kernel limit but became known", limit+1)
	}
	for i := limit; i >= 0; i-- {
		target := "."
		if i < limit {
			target = fmt.Sprintf("chain%d", i+1)
		}
		if err := os.Symlink(target, filepath.Join(deep, fmt.Sprintf("chain%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	chain := plainStepUpProof{}
	if _, ok := chain.place(deep + "/chain0/.."); ok {
		t.Fatalf("%d links inside one target chain exceeded the kernel limit but became known", limit+1)
	}
}

func TestPlainStepUpAtRootAndBeyondRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path proof")
	}
	root := t.TempDir()
	plain := filepath.Join(root, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"/../" + strings.TrimPrefix(plain, "/") + "/..",
		"/../../../" + strings.TrimPrefix(plain, "/") + "/..",
	} {
		p := plainStepUpProof{}
		if got, ok := p.place(raw); !ok || got != root {
			t.Errorf("%q: got %q known=%v, want %q", raw, got, ok, root)
		}
	}
}

func TestPlainStepUpCacheResolvesLinkedAncestorAcrossEffects(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path proof")
	}
	root := t.TempDir()
	outside := filepath.Join(root, "outside", "deep")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	newEffect := func() effects.Effect {
		return effects.Effect{
			Kind:        effects.KindWrite,
			Target:      effects.Target{Type: effects.TargetPath, Lexical: link + "/../.claude/settings.json"},
			TargetState: effects.TargetStateUnknown,
			Reasons:     []effects.Reason{{Code: effects.ReasonNonCanonicalPath, Scope: effects.ScopeTarget}},
		}
	}
	proof := plainStepUpProof{}
	want := filepath.Join(root, "outside", ".claude", "settings.json")
	for i := 0; i < 2; i++ {
		effect := newEffect()
		proof.promote(&effect, effects.FlavorPOSIX)
		if effect.TargetState != effects.TargetStateKnown || effect.Target.Path != want {
			t.Fatalf("effect %d: linked ancestor reached %q state=%s, want physical %q", i, effect.Target.Path, effect.TargetState, want)
		}
	}
	if known, seen := proof.checked[link]; !seen || known {
		t.Fatalf("linked ancestor cache: seen=%v known=%v, want seen false", seen, known)
	}
}

func TestPlainStepUpBacktrackingWorkIsLinear(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path proof")
	}
	const levels = 400
	deep := t.TempDir()
	for i := 0; i < levels; i++ {
		deep = filepath.Join(deep, "d")
		if err := os.Mkdir(deep, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	raw := deep + strings.Repeat("/..", levels)
	want := filepath.Clean(deep + strings.Repeat("/..", levels))
	allocs := testing.AllocsPerRun(2, func() {
		proof := plainStepUpProof{}
		if got, ok := proof.place(raw); !ok || got != want {
			t.Fatalf("backtracking: got %q known=%v, want %q", got, ok, want)
		}
	})
	if allocs > levels*20 {
		t.Errorf("backtracking allocations %.0f for %d levels; prefix work is no longer linear", allocs, levels)
	}
}
