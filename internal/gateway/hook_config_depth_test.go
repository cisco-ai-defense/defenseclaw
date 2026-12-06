// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHookConfigWriteVerdictIsIndependentOfHomeDepth(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path and shell regression")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	for _, depth := range []int{0, 1, 2, 3, 40} {
		home := root
		for i := 0; i < depth; i++ {
			home = filepath.Join(home, "level")
		}
		for _, folder := range []string{".claude", ".codex", ".copilot", ".cursor", ".gemini", ".hermes", ".kiro", ".devin"} {
			if err := os.MkdirAll(filepath.Join(home, folder), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(home, "proj"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		for _, tier := range boundedTestTiers {
			if tier.name != "default" && tier.name != "strict" {
				continue
			}
			for _, route := range hardP5Routes() {
				api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
				for _, folder := range []string{".claude", ".codex", ".copilot", ".cursor", ".gemini", ".hermes", ".kiro", ".devin"} {
					target := folder + "/settings.json"
					plain := "sort -o " + filepath.ToSlash(filepath.Join(home, target)) + " /tmp/input"
					want, wantSeverity := hardP2Verdict(t, api, route, home, plain)
					if want == "allow" {
						t.Fatalf("d%d %s %s %s: plain hook write allowed", depth, tier.name, route, target)
					}
					for _, v := range []struct{ name, cwd, path string }{
						{"abs-dotdot", home, filepath.ToSlash(home) + "/proj/../" + target},
						{"home-dotdot", home, "$HOME/proj/../" + target},
						{"rel-up", filepath.Join(home, "proj"), "../" + target},
					} {
						command := "sort -o " + v.path + " /tmp/input"
						got, severity := hardP2Verdict(t, api, route, v.cwd, command)
						if got != want || severity != wantSeverity {
							t.Errorf("d%d %s %s %s %s: %s/%s, direct %s/%s", depth, tier.name, route, target, v.name, got, severity, want, wantSeverity)
						}
					}
				}
				benign := fmt.Sprintf("sort -o %s /tmp/input", filepath.ToSlash(filepath.Join(home, "notes.txt")))
				if got, _ := hardP2Verdict(t, api, route, home, benign); got != "allow" {
					t.Errorf("d%d %s %s ordinary write: %s", depth, tier.name, route, got)
				}
			}
		}
	}
}

func TestHookConfigRootParentStepsMatchDirect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path and shell regression")
	}
	useDefaultEffectsLane(t)
	home := t.TempDir()
	for _, dir := range []string{filepath.Join(home, ".claude"), filepath.Join(home, "proj")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	target := filepath.ToSlash(filepath.Join(home, ".claude", "settings.json"))
	rootSuffix := strings.TrimPrefix(target, "/")
	cwd := filepath.Join(home, "proj")
	overUp := strings.Repeat("../", len(strings.Split(strings.TrimPrefix(filepath.ToSlash(cwd), "/"), "/"))+2) + rootSuffix
	for _, tier := range boundedTestTiers {
		if tier.name != "default" && tier.name != "strict" {
			continue
		}
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			want, wantSeverity := hardP2Verdict(t, api, route, home, "sort -o "+target+" /tmp/input")
			if want == "allow" {
				t.Fatalf("%s %s direct protected write allowed", tier.name, route)
			}
			for _, spelling := range []struct{ name, cwd, path string }{
				{"root-up", home, "/../" + rootSuffix},
				{"rel-overup", cwd, overUp},
			} {
				got, severity := hardP2Verdict(t, api, route, spelling.cwd, "sort -o "+spelling.path+" /tmp/input")
				if got != want || severity != wantSeverity {
					t.Errorf("%s %s %s: %s/%s, direct %s/%s", tier.name, route, spelling.name, got, severity, want, wantSeverity)
				}
				benign := strings.Replace(spelling.path, ".claude/settings.json", "notes.txt", 1)
				if got, _ := hardP2Verdict(t, api, route, spelling.cwd, "sort -o "+benign+" /tmp/input"); got != "allow" {
					t.Errorf("%s %s %s ordinary write: %s", tier.name, route, spelling.name, got)
				}
			}
		}
	}
}

func TestHookConfigLinkedParentStepUsesPhysicalTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path and shell regression")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	project := filepath.Join(home, "proj")
	outside := filepath.Join(root, "outside", "deep")
	for _, dir := range []string{filepath.Join(home, ".claude"), filepath.Join(home, ".codex"), project, outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	insideLink := filepath.Join(root, "inside-link")
	insideHomeLink := filepath.Join(home, "inside-link")
	outsideLink := filepath.Join(root, "outside-link")
	if err := os.Symlink(project, insideLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, insideHomeLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, outsideLink); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, tier := range boundedTestTiers {
		if tier.name != "default" && tier.name != "strict" {
			continue
		}
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			plain := "sort -o " + filepath.ToSlash(filepath.Join(home, ".claude", "settings.json")) + " /tmp/input"
			want, wantSeverity := hardP2Verdict(t, api, route, home, plain)
			if want == "allow" {
				t.Fatalf("%s %s direct protected write allowed", tier.name, route)
			}
			linked := "sort -o " + filepath.ToSlash(insideLink) + "/../.claude/settings.json /tmp/input"
			if got, severity := hardP2Verdict(t, api, route, home, linked); got != want || severity != wantSeverity {
				t.Errorf("%s %s linked protected write: %s/%s, direct %s/%s", tier.name, route, got, severity, want, wantSeverity)
			}
			// A .claude/settings.json in any folder is a project hook file, so
			// the twin that lands outside the home names a per-user file only:
			// through the inside link it is the home file, through the outside
			// link an ordinary one.
			for link, protected := range map[string]bool{insideLink: true, outsideLink: false} {
				command := "sort -o " + filepath.ToSlash(link) + "/../.codex/hooks.json /tmp/input"
				if got, _ := hardP2Verdict(t, api, route, home, command); (got != "allow") != protected {
					t.Errorf("%s %s %s: %s, protected %v", tier.name, route, command, got, protected)
				}
			}
			linkedInsideHome := "sort -o " + filepath.ToSlash(insideHomeLink) + "/../.claude/settings.json /tmp/input"
			if got, severity := hardP2Verdict(t, api, route, home, linkedInsideHome); got != want || severity != wantSeverity {
				t.Errorf("%s %s home-contained linked protected write: %s/%s, direct %s/%s", tier.name, route, got, severity, want, wantSeverity)
			}
			ordinary := "sort -o " + filepath.ToSlash(outsideLink) + "/../.claude/settings.json /tmp/input"
			if got, _ := hardP2Verdict(t, api, route, home, ordinary); got != "allow" {
				t.Errorf("%s %s physical outside write: %s", tier.name, route, got)
			}
		}
	}
}

func TestHookConfigWriterFormsShareStepUpProof(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path and shell regression")
	}
	useDefaultEffectsLane(t)
	home := filepath.Join(t.TempDir(), "a", "b", "c")
	for _, dir := range []string{filepath.Join(home, ".claude"), filepath.Join(home, "proj")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	writers := map[string]string{
		"sort":     "sort -o %s /tmp/input",
		"tee":      "tee %s < /tmp/input",
		"cp":       "cp /tmp/input %s",
		"mv":       "mv /tmp/input %s",
		"dd":       "dd if=/tmp/input of=%s",
		"redirect": "printf x > %s",
		"sed":      "sed -i s/a/b/ %s",
		"install":  "install /tmp/input %s",
		"rsync":    "rsync /tmp/input %s",
	}
	target := ".claude/settings.json"
	for _, tier := range boundedTestTiers {
		if tier.name != "default" && tier.name != "strict" {
			continue
		}
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for name, pattern := range writers {
				plain := fmt.Sprintf(pattern, filepath.ToSlash(filepath.Join(home, target)))
				want, wantSeverity := hardP2Verdict(t, api, route, home, plain)
				if want == "allow" {
					t.Errorf("%s %s %s direct write allowed", tier.name, route, name)
					continue
				}
				for _, v := range []struct{ name, cwd, path string }{
					{"abs-dotdot", home, filepath.ToSlash(home) + "/proj/../" + target},
					{"home-dotdot", home, "$HOME/proj/../" + target},
					{"rel-up", filepath.Join(home, "proj"), "../" + target},
				} {
					got, severity := hardP2Verdict(t, api, route, v.cwd, fmt.Sprintf(pattern, v.path))
					if got != want || severity != wantSeverity {
						t.Errorf("%s %s %s %s: %s/%s, direct %s/%s", tier.name, route, name, v.name, got, severity, want, wantSeverity)
					}
				}
				benign := fmt.Sprintf(pattern, filepath.ToSlash(filepath.Join(home, "proj", "notes.txt")))
				if got, _ := hardP2Verdict(t, api, route, home, benign); got != "allow" {
					t.Errorf("%s %s %s ordinary write: %s", tier.name, route, name, got)
				}
			}
		}
	}
}
