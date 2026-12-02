// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package shirudo

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

func hookCatalog(files, postfixes []string) kernel.Set {
	return kernel.Set{OptIn: []kernel.Control{{
		ID: kernel.ControlAgentHookConfigWrite, RuleID: "tamper.agent_hook_config_write",
		Access: kernel.AccessWrite, Subject: kernel.SubjectDescendants, Links: true,
		Files: files, Postfixes: postfixes,
	}}}
}

func TestBuildPlanEncoderInput(t *testing.T) {
	in := PlanInput{
		Catalog: hookCatalog(nil, []string{"/.claude/settings.json"}),
		Installs: []kernelpolicy.Install{{
			Connector: "claudecode", Native: []string{"/agent/bin/claude"},
			NativeLaunches: []string{"/usr/bin/claude"},
		}},
		Enforce: true,
	}
	got, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{
		Agents: []Agent{{
			Exe: Pattern{Part: [Depth]Glob{
				{Prefix: "claude", Used: true}, {Prefix: "bin", Used: true}, {Prefix: "agent", Used: true},
			}}, Connector: 1,
		}},
		Targets: []Target{{
			File: Pattern{Part: [Depth]Glob{
				{Prefix: "settings.json", Used: true}, {Prefix: ".claude", Used: true},
			}},
			Connectors: 1, Rule: 0, Enforce: true,
			Ops: OpOpenWrite | OpTruncate | OpRename | OpUnlink | OpCreate | OpLink | OpSymlink,
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("encoder input:\n got %+v\nwant %+v", got, want)
	}
	encoded, err := got.MarshalBinary()
	if err != nil || len(encoded) != PolicySize {
		t.Fatalf("encoder returned %d bytes, %v", len(encoded), err)
	}
}

func TestBuildPlanAnchors(t *testing.T) {
	installs := []kernelpolicy.Install{
		{UID: 1001, Connector: "codex", Native: []string{"/usr/bin/codex"}},
		{UID: 1002, Connector: "codex", Native: []string{"/usr/bin/codex"}},
		{UID: 1003, Connector: "claudecode", Native: []string{
			"/home/dev/.local/share/claude/versions/2.1.100",
			"/home/dev/.local/share/claude/versions/2.1.101",
		}},
		{UID: 1003, Connector: "copilot", Entries: []string{"/apps/copilot.js"}},
		{UID: 1003, Connector: "cursor-ide", Native: []string{"/apps/cursor"}},
	}
	for _, tc := range []struct {
		name         string
		allowed      map[string]bool
		wantPrograms []string
		bits         uint32
		enforce      bool
	}{
		{"observe", nil, []string{"/usr/bin/codex", "/home/dev/.local/share/claude/versions/2.1.102"}, 3, false},
		{"enforce selected connector", map[string]bool{"codex": true}, []string{"/usr/bin/codex"}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := PlanInput{
				Catalog: hookCatalog(nil, []string{"/.codex/config.toml", "/.claude/settings.json", "/.codex/config.toml"}),
				Homes:   map[int]string{1003: "/home/dev"}, Installs: slices.Clone(installs),
				Connectors: tc.allowed, Enforce: tc.enforce,
			}
			p, err := BuildPlan(in)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Agents) != len(tc.wantPrograms) || len(p.Targets) != 2 {
				t.Fatalf("got %d agents and %d targets", len(p.Agents), len(p.Targets))
			}
			for _, program := range tc.wantPrograms {
				if !slices.ContainsFunc(p.Agents, func(a Agent) bool { return a.Exe.Match(program) }) {
					t.Errorf("no anchor for %s", program)
				}
			}
			for _, other := range []string{"/apps/cursor", "/usr/bin/node", "/other/bin/claude"} {
				if slices.ContainsFunc(p.Agents, func(a Agent) bool { return a.Exe.Match(other) }) {
					t.Errorf("unexpected anchor for %s", other)
				}
			}
			if tc.bits == 3 {
				for _, agent := range p.Agents {
					want := uint32(1)
					if agent.Exe.Match("/usr/bin/codex") {
						want = 2
					}
					if agent.Connector != want {
						t.Errorf("connector bit for %s = %d, want %d", agent.Exe, agent.Connector, want)
					}
				}
			}
			for _, target := range p.Targets {
				if target.Connectors != tc.bits || target.Enforce != tc.enforce || target.Ops != hookFileOps {
					t.Errorf("unexpected target: %+v", target)
				}
			}

			slices.Reverse(in.Installs)
			slices.Reverse(in.Catalog.OptIn[0].Postfixes)
			reordered, err := BuildPlan(in)
			if err != nil {
				t.Fatal(err)
			}
			first, err := p.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			second, err := reordered.MarshalBinary()
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("reordered inputs changed the encoded policy: %v", err)
			}
		})
	}
}

func TestBuildPlanBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		agents  int
		targets int
		limited bool
	}{
		{"exact bounds", AgentMax, TargetMax, false},
		{"too many agents", AgentMax + 1, TargetMax, true},
		{"too many targets", AgentMax, TargetMax + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := kernelpolicy.Install{Connector: "codex"}
			for i := range tc.agents {
				a.Native = append(a.Native, fmt.Sprintf("/agent/bin/codex-%02d", i))
			}
			var postfixes []string
			for i := range tc.targets {
				postfixes = append(postfixes, fmt.Sprintf("/.codex/hooks-%02d.json", i))
			}
			p, err := BuildPlan(PlanInput{
				Installs: []kernelpolicy.Install{a}, Catalog: hookCatalog(nil, postfixes),
			})
			if tc.limited {
				if !errors.Is(err, ErrLimit) || len(p.Agents)+len(p.Targets) != 0 {
					t.Fatalf("expected a bound error and zero policy, got %v, %+v", err, p)
				}
				return
			}
			if err != nil || len(p.Agents) != tc.agents || len(p.Targets) != tc.targets {
				t.Fatalf("expected %d/%d agents/targets, got %d/%d: %v",
					tc.agents, tc.targets, len(p.Agents), len(p.Targets), err)
			}
		})
	}
}

func TestBuildPlanBoundsDistinctHomeTargets(t *testing.T) {
	for _, users := range []int{TargetMax / 2, TargetMax/2 + 1} {
		t.Run(fmt.Sprint(users), func(t *testing.T) {
			root := t.TempDir()
			in := PlanInput{
				Catalog: hookCatalog([]string{".codex/hooks.json"}, nil),
				Homes:   make(map[int]string),
				FS:      planTestFS{kernelpolicy.OSFS()},
			}
			for i := range users {
				uid := 1001 + i
				home := filepath.Join(root, fmt.Sprintf("dev-%02d", i))
				if err := os.Mkdir(home, 0o700); err != nil {
					t.Fatal(err)
				}
				in.Homes[uid] = home
				in.Installs = append(in.Installs, kernelpolicy.Install{
					UID: uid, Connector: "codex", Native: []string{"/usr/bin/codex"},
				})
			}
			p, err := BuildPlan(in)
			if users*2 > TargetMax {
				if !errors.Is(err, ErrLimit) || len(p.Agents)+len(p.Targets) != 0 {
					t.Fatalf("expected target bound and zero policy, got %v", err)
				}
				return
			}
			if err != nil || len(p.Agents) != 1 || len(p.Targets) != users*2 {
				t.Fatalf("got %d agents, %d targets for %d users: %v", len(p.Agents), len(p.Targets), users, err)
			}
		})
	}
}

func TestBuildPlanRejectsUnrepresentableInputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*PlanInput)
		want string
	}{
		{"missing catalog control", func(in *PlanInput) { in.Catalog = kernel.Set{} }, "catalog lacks"},
		{"credential control", func(in *PlanInput) { in.Catalog.OptIn[0].Access = kernel.AccessOpen }, "unsupported catalog"},
		{"script only", func(in *PlanInput) {
			in.Installs[0].Native = nil
			in.Installs[0].Entries = []string{"/apps/codex.js"}
		}, "no selected native"},
		{"relative install", func(in *PlanInput) { in.Installs[0].Native[0] = "agent/bin/codex" }, "clean absolute"},
		{"glob install", func(in *PlanInput) { in.Installs[0].Native[0] = "/usr/bin/cod?x" }, "literal"},
		{"ambiguous connectors", func(in *PlanInput) {
			in.Installs = append(in.Installs, kernelpolicy.Install{Connector: "copilot", Native: []string{"/usr/bin/codex"}})
		}, "patterns overlap"},
		{"absolute home-relative entry", func(in *PlanInput) { in.Catalog.OptIn[0].Files = []string{"/.codex/a"} }, "relative parts"},
		{"traversal catalog entry", func(in *PlanInput) { in.Catalog.OptIn[0].Files = []string{"../other/a"} }, "empty, . or .."},
		{"wildcard catalog entry", func(in *PlanInput) { in.Catalog.OptIn[0].Files = []string{".hooks/*.json"} }, "literal"},
		{"non-catalog path depth", func(in *PlanInput) {
			in.Catalog.OptIn[0].Files = []string{strings.Repeat("a/", Depth) + "settings.json"}
		}, "components"},
		{"long component", func(in *PlanInput) {
			in.Catalog.OptIn[0].Files = []string{".codex/" + strings.Repeat("a", GlobMax+1)}
		}, "bytes"},
		{"missing home", func(in *PlanInput) { in.Catalog.OptIn[0].Files = []string{".codex/hooks.json"} }, "absolute home"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := PlanInput{
				Catalog:  hookCatalog(nil, []string{"/.codex/config.toml"}),
				Installs: []kernelpolicy.Install{{Connector: "codex", Native: []string{"/usr/bin/codex"}}},
			}
			tc.edit(&in)
			p, err := BuildPlan(in)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(p.Agents)+len(p.Targets) != 0 {
				t.Fatalf("wanted a zero policy and %q error, got %v, %+v", tc.want, err, p)
			}
		})
	}
}

// Mask OSFS's mount introspection so the same fixture models a normal
// directory regardless of the filesystem hosting the test.
type planTestFS struct{ kernelpolicy.FS }

func (f planTestFS) Readlink(p string) (string, error) { return os.Readlink(p) }

func TestBuildPlanSymlinkTargets(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "dev")
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "real.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, ".codex", "hooks.json")
	if err := os.Symlink("real.json", link); err != nil {
		t.Fatal(err)
	}
	homeLink := filepath.Join(root, "local-home")
	if err := os.Symlink("dev", homeLink); err != nil {
		t.Fatal(err)
	}

	in := PlanInput{
		Catalog:  hookCatalog([]string{".codex/hooks.json", ".codex/new.json"}, nil),
		Installs: []kernelpolicy.Install{{UID: 1001, Connector: "codex", Native: []string{"/usr/bin/codex"}}},
		Homes:    map[int]string{1001: homeLink}, FS: planTestFS{kernelpolicy.OSFS()},
	}
	p, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Op{
		"dev/.codex/real.json":  hookFileOps,
		"dev/.codex/new.json":   hookFileOps,
		"dev/.codex/hooks.json": hookLinkOps,
		"dev/.codex":            hookDirOps,
	}
	if len(p.Targets) != len(want) {
		t.Fatalf("targets = %+v", p.Targets)
	}
	for _, target := range p.Targets {
		if target.Ops != want[target.File.String()] {
			t.Errorf("unexpected target: %+v", target)
		}
	}

	outside := filepath.Join(root, "other.json")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../other.json", link); err != nil {
		t.Fatal(err)
	}
	if p, err := BuildPlan(in); err == nil || !strings.Contains(err.Error(), "path_outside_home") || len(p.Targets) != 0 {
		t.Fatalf("out-of-home resolution = %+v, %v", p, err)
	}
}

func TestBuildPlanFullCatalogTetragonParity(t *testing.T) {
	if Depth == 3 {
		t.Skip("waiting for the four-component shield encoder")
	}
	set, err := kernel.Load()
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "dev")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	home, err = filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	const uid = 1001
	installs := []kernelpolicy.Install{{UID: uid, Connector: "codex", Native: []string{"/usr/bin/codex"}}}
	fsys := planTestFS{kernelpolicy.OSFS()}
	tetra, err := kernelpolicy.Compile(kernelpolicy.Input{
		Enrollment: kernelpolicy.Enrollment{Rows: []kernelpolicy.Enrolled{{UID: uid, Home: home, Connector: "codex"}}},
		Installs:   installs, FS: fsys, OptIn: []string{kernel.ControlAgentHookConfigWrite},
		Descendants: &kernelpolicy.Scope{Mode: kernelpolicy.PolicyEnforce, UIDs: []int{uid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(tetra.Policies, func(p kernelpolicy.Policy) bool { return p.Family == kernelpolicy.FamilyDescendants })
	if i < 0 {
		t.Fatalf("no Tetragon hook-config policy: %v", tetra.Notes)
	}
	shield, err := BuildPlan(PlanInput{
		Catalog: set, Homes: map[int]string{uid: home}, Installs: installs, FS: fsys, Enforce: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	index := tetra.Policies[i].Paths
	var tetragon []string
	for file := range index.Exact {
		tetragon = append(tetragon, file)
	}
	for postfix := range index.Postfixes {
		tetragon = append(tetragon, "/workspace/project"+postfix)
	}
	for _, file := range tetragon {
		if !slices.ContainsFunc(shield.Targets, func(target Target) bool { return target.File.Match(file) }) {
			t.Errorf("Tetragon path %q missing from Shirudo", file)
		}
	}
	for _, target := range shield.Targets {
		if !slices.ContainsFunc(tetragon, target.File.Match) {
			t.Errorf("Shirudo pattern %s has no Tetragon catalog path", target.File)
		}
	}
	for _, file := range []string{"/else/opencode/plugins/defenseclaw.js", "/else/amp/plugins/defenseclaw.ts"} {
		if slices.ContainsFunc(shield.Targets, func(target Target) bool { return target.File.Match(file) }) {
			t.Errorf("Shirudo widened a catalog name to %q", file)
		}
	}
}
