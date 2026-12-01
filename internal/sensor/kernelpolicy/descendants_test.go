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

package kernelpolicy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

func allOptIn(t *testing.T) []string {
	t.Helper()
	ids, err := kernel.Expand(kernel.OptInFamilies())
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func findPolicy(c Compiled, family Family) *Policy {
	for i := range c.Policies {
		if c.Policies[i].Family == family {
			return &c.Policies[i]
		}
	}
	return nil
}

// Without an opt-in control nothing of the descendants families renders, and
// the built-in policies are byte for byte what they were: turning the
// feature off costs nothing and changes nothing.
func TestNoOptInRendersNoDescendantsPolicy(t *testing.T) {
	w := newWorld(t, baseTargets)
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	in := Input{Observe: true, Connect: true, Roots: roots.Roots,
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Burnin: &Scope{Mode: PolicyMonitor, UIDs: []int{1002}}}
	without := w.compile(in)
	in.Descendants = &Scope{Mode: PolicyEnforce, UIDs: []int{1001}} // a scope alone renders nothing
	stillWithout := w.compile(in)
	in.OptIn = allOptIn(t)
	with := w.compile(in)
	for _, c := range []Compiled{without, stillWithout} {
		if findPolicy(c, FamilyDescendants) != nil || findPolicy(c, FamilyDescendantsBurnin) != nil {
			t.Fatal("a descendants policy rendered without an opt-in control")
		}
	}
	for _, family := range []Family{FamilyObserve, FamilyConnect, FamilyControls, FamilyBurnin} {
		a, b := findPolicy(without, family), findPolicy(with, family)
		if (a == nil) != (b == nil) || (a != nil && (a.Name != b.Name || string(a.YAML) != string(b.YAML))) {
			t.Fatalf("%s changed when opt-in controls were turned on", family)
		}
	}
	if findPolicy(with, FamilyDescendants) == nil {
		t.Fatal("no descendants policy with the opt-in controls on")
	}
}

// The descendants policy never denies the agent process itself: every hook
// starts with the NoPost exemption of the agent's own binaries (no
// followChildren), and every deny follows the same binaries with
// followChildren. Credentials are any open; hook files are write opens, by
// name and by project postfix, and their link, rename and symlink.
func TestDescendantsPolicyExemptsTheAgentItself(t *testing.T) {
	w := newWorld(t, baseTargets)
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: allOptIn(t),
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil || p.Mode != PolicyEnforce {
		t.Fatalf("descendants policy = %+v, notes %v", p, c.Notes)
	}
	if v := Lint(p.YAML, LintOptions{Homes: []string{"/home/alice", "/home/bob"}, FS: w.fs}); len(v) != 0 {
		t.Fatalf("lint: %v", v)
	}
	hooks := map[string]bool{}
	for _, hook := range p.tp.Spec.LsmHooks {
		hooks[hook.Hook] = true
		if len(hook.Selectors) < 2 || len(hook.Selectors) > MaxSelectors {
			t.Fatalf("%s has %d selectors", hook.Hook, len(hook.Selectors))
		}
		root := hook.Selectors[0]
		if !isRootExemption(root) || len(root.MatchBinaries) != 1 || root.MatchBinaries[0].FollowChildren {
			t.Fatalf("%s does not start with the agent exemption: %+v", hook.Hook, root)
		}
		for _, sel := range hook.Selectors[1:] {
			if !isOverride(sel) || !sel.MatchBinaries[0].FollowChildren || !exemptsAnchorOf(root, sel) {
				t.Fatalf("%s selector %+v", hook.Hook, sel)
			}
			// Only alice (1001), the user in scope: never root, never bob.
			uid, mask, paths := uidMaskPaths(sel)
			if !slices.Equal(uid, []string{"1001"}) {
				t.Fatalf("%s selector uid %v", hook.Hook, uid)
			}
			for _, p := range paths {
				if strings.HasPrefix(p, "/home/bob/") || strings.HasPrefix(p, "/root/") {
					t.Fatalf("%s names %s", hook.Hook, p)
				}
			}
			// file_open: a credential is denied on any open, a hook file only
			// on a write open.
			if hook.Hook == "file_open" {
				credential := slices.Contains(paths, "/home/alice/.aws/credentials")
				hookFile := slices.Contains(paths, "/home/alice/.claude/settings.json") || slices.Contains(paths, "/.claude/settings.json")
				if credential == hookFile || credential == mask {
					t.Fatalf("file_open selector credential=%v hook=%v mask=%v: %v", credential, hookFile, mask, paths)
				}
			}
		}
	}
	// A credential renamed or linked elsewhere is the same secret, and so is
	// one in a renamed folder: the name-change hooks cover the files and
	// every folder they are in.
	for hook, want := range map[string][]string{
		"path_rename": {"/home/alice/.aws/credentials", "/home/alice/.aws", "/home/alice/.config/gcloud", "/home/alice/.config", "/home/alice/.claude", "/home/alice/.claude/settings.json"},
		"path_link":   {"/home/alice/.aws/credentials", "/home/alice/.kube/config", "/home/alice/.claude/settings.json"},
	} {
		got := hookValues(*p, hook)
		for _, value := range want {
			if !slices.Contains(got, value) {
				t.Fatalf("%s lacks %s: %v", hook, value, got)
			}
		}
	}
	if got := hookValues(*p, "path_link"); slices.Contains(got, "/home/alice/.aws") {
		t.Fatalf("path_link names a folder: %v", got)
	}
	if got := p.Paths.ControlOf("/home/alice/.aws"); got != "kernel.credential_file_read.aws_config" && got != "kernel.credential_file_read.aws_credentials" {
		t.Fatalf("folder attribution = %q", got)
	}
	for _, want := range []string{"file_open", "path_link", "path_rename", "path_symlink", "path_unlink", "path_truncate"} {
		if !hooks[want] {
			t.Fatalf("no %s hook: %v", want, hooks)
		}
	}
	// A symlink cannot be planted at a folder a hook file would be made in.
	if got := hookValues(*p, "path_symlink"); !slices.Contains(got, "/home/alice/.kiro/hooks") || !slices.Contains(got, "/home/alice/.claude/settings.json") {
		t.Fatalf("path_symlink lacks a hook folder or file: %v", got)
	}
	// Delete and truncate(2) cover the hook files, never a credential (a
	// credential removed is no secret read).
	for _, hook := range []string{"path_unlink", "path_truncate"} {
		got := hookValues(*p, hook)
		if !slices.Contains(got, "/home/alice/.claude/settings.json") || !slices.Contains(got, "/.kiro/hooks/defenseclaw.json") {
			t.Fatalf("%s lacks the hook files: %v", hook, got)
		}
		if slices.Contains(got, "/home/alice/.aws/credentials") || slices.Contains(got, "/home/alice/.claude") {
			t.Fatalf("%s names a credential or a folder: %v", hook, got)
		}
	}
	text := string(p.YAML)
	for _, want := range []string{"/.aws/credentials", "/.kube/config", "/.claude/settings.json", "operator: Postfix", "/.github/copilot/settings.json"} {
		if !strings.Contains(text, want) {
			t.Fatalf("policy lacks %q:\n%s", want, text)
		}
	}
	if got := p.Paths.ControlOf("/srv/repo/.kiro/hooks/defenseclaw.json"); got != kernel.ControlAgentHookConfigWrite {
		t.Fatalf("postfix attribution = %q", got)
	}
}

// Rule 4 still refuses a deny on a provider credential or agent state path
// in a descendants policy whose hook does not start with the exemption of
// the same anchor, and everywhere in a controls policy.
func TestLintWaivesRule4OnlyBehindTheAgentExemption(t *testing.T) {
	w := newWorld(t, baseTargets)
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: []string{"kernel.credential_file_read.aws_credentials"},
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	opts := LintOptions{Homes: []string{"/home/alice", "/home/bob"}, FS: w.fs}
	lintWith := func(mutate func(*tracingPolicy)) []Violation {
		tp := p.tp
		tp.Spec.LsmHooks = append([]tpLsm(nil), p.tp.Spec.LsmHooks...)
		hook := tp.Spec.LsmHooks[0]
		hook.Selectors = append([]tpSelector(nil), hook.Selectors...)
		tp.Spec.LsmHooks[0] = hook
		mutate(&tp)
		data, err := render(FamilyDescendants, tp, PolicyEnforce, p.digest)
		if err != nil {
			t.Fatal(err)
		}
		return Lint(data, opts)
	}
	has := func(vs []Violation, rule int) bool {
		for _, v := range vs {
			if v.Rule == rule {
				return true
			}
		}
		return false
	}
	if vs := lintWith(func(*tracingPolicy) {}); len(vs) != 0 {
		t.Fatalf("as rendered: %v", vs)
	}
	noExemption := lintWith(func(tp *tracingPolicy) { tp.Spec.LsmHooks[0].Selectors = tp.Spec.LsmHooks[0].Selectors[1:] })
	if !has(noExemption, 4) || !has(noExemption, 2) {
		t.Fatalf("without the exemption: %v", noExemption)
	}
	otherAnchor := lintWith(func(tp *tracingPolicy) {
		root := tp.Spec.LsmHooks[0].Selectors[0]
		root.MatchBinaries = []tpBinaries{{Operator: "In", Values: []string{"/usr/bin/other"}}}
		tp.Spec.LsmHooks[0].Selectors[0] = root
	})
	if !has(otherAnchor, 4) {
		t.Fatalf("exemption of another anchor: %v", otherAnchor)
	}
	// The same selectors under the controls family name: no waiver.
	tp := p.tp
	tp.Metadata.Name = strings.Replace(tp.Metadata.Name, "descendants", "controls", 1)
	data, err := render(FamilyControls, tp, PolicyEnforce, p.digest)
	if err != nil {
		t.Fatal(err)
	}
	if vs := Lint(data, opts); !has(vs, 4) {
		t.Fatalf("controls family waived rule 4: %v", vs)
	}
}

// The plan mirrors the controls scope for the opt-in controls, and an
// operator override of the descendants policy (monitor or delete) holds.
func TestPlanMirrorsControlsForDescendants(t *testing.T) {
	enrollment := newWorld(t, baseTargets).enroll
	base := PlanInput{
		Intent:     Intent{Mode: ModeEnforce, EnforceConnectors: []string{"claudecode", "codex"}, Controls: allOptIn(t)},
		Agent:      Agent{Version: "v1.7.1", PID: 10, LSMKnown: true, LSM: true, KeepSensorsOnExitKnown: true},
		Enrollment: enrollment, Ready: func(int) bool { return true },
	}
	base.Intent.EnforceAcks = []string{base.Intent.Digest()}
	plan := MakePlan(base)
	if plan.Controls == nil || plan.Descendants == nil || plan.Descendants.Mode != PolicyEnforce || plan.Effective != ModeEnforce {
		t.Fatalf("plan = %+v", plan)
	}
	// The built-in ack does not approve a host that turns opt-ins on.
	stale := base
	stale.Intent.EnforceAcks = []string{Digest()}
	if plan := MakePlan(stale); plan.Effective == ModeEnforce || plan.Descendants == nil || plan.Descendants.Mode != PolicyMonitor {
		t.Fatalf("built-in ack plan = %+v", plan)
	}
	monitored := base
	monitored.Overrides = map[Family]Override{FamilyDescendants: {Kind: OverrideMonitor}}
	if plan := MakePlan(monitored); plan.Descendants == nil || plan.Descendants.Mode != PolicyMonitor || plan.Controls.Mode != PolicyEnforce {
		t.Fatalf("monitor override plan = %+v", plan)
	}
	deleted := base
	deleted.Overrides = map[Family]Override{FamilyDescendants: {Kind: OverrideDeleted}}
	if plan := MakePlan(deleted); plan.Descendants != nil || plan.Controls == nil {
		t.Fatalf("delete override plan = %+v", plan)
	}
	// Deleting the controls policy stops every kernel deny, as the status it
	// gives the ready users says: the descendants policy goes with it.
	controlsDeleted := base
	controlsDeleted.Overrides = map[Family]Override{FamilyControls: {Kind: OverrideDeleted}}
	if plan := MakePlan(controlsDeleted); plan.Descendants != nil || plan.Controls != nil || plan.UIDs[1001].State != UIDMonitor {
		t.Fatalf("controls delete plan = %+v", plan)
	}
	controlsMonitored := base
	controlsMonitored.Overrides = map[Family]Override{FamilyControls: {Kind: OverrideMonitor}}
	if plan := MakePlan(controlsMonitored); plan.Descendants == nil || plan.Descendants.Mode != PolicyMonitor {
		t.Fatalf("controls monitor plan = %+v", plan)
	}
	off := base
	off.Intent.Controls = nil
	if plan := MakePlan(off); plan.Descendants != nil {
		t.Fatalf("no opt-in plan = %+v", plan)
	}
}

// A user who points one protected name out of its state root (into ~/.git,
// or into another agent's state root) drops that one path with a note; every
// other path of the policy, and of every other control, stays denied. A name
// linked within its own root (~/.kube/config to ~/.kube/configs/prod.yaml)
// or out of every forbidden root (~/.aws to ~/dotfiles/aws) stays denied at
// the file it resolves to, and the folders it is in are rename values.
func TestDescendantsPlantedLinkDropsOnlyItsPath(t *testing.T) {
	w := newWorld(t, baseTargets)
	w.fs.mkdir("/home/alice/.git", "/home/alice/.docker", "/home/alice/.claude", "/home/alice/.codex",
		"/home/alice/.kube/configs", "/home/alice/dotfiles/aws")
	w.fs.file("/home/alice/.git/config.json", 0o600)
	w.fs.symlink("/home/alice/.docker/config.json", "/home/alice/.git/config.json")
	w.fs.file("/home/alice/.codex/auth.json", 0o600)
	w.fs.symlink("/home/alice/.claude/settings.json", "/home/alice/.codex/auth.json")
	w.fs.file("/home/alice/.kube/configs/prod.yaml", 0o600)
	w.fs.symlink("/home/alice/.kube/config", "/home/alice/.kube/configs/prod.yaml")
	w.fs.symlink("/home/alice/.aws", "/home/alice/dotfiles/aws")
	w.fs.mkdir("/home/alice/.cursor/hooks.d")
	w.fs.file("/home/alice/.cursor/hooks.d/real.json", 0o600)
	w.fs.symlink("/home/alice/.cursor/hooks.json", "/home/alice/.cursor/hooks.d/real.json")
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: allOptIn(t),
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	for _, note := range c.Notes {
		if strings.HasPrefix(note, "kernel_policy_lint:") {
			t.Fatalf("a selector was dropped: %v", c.Notes)
		}
	}
	text := string(p.YAML)
	for _, gone := range []string{"/home/alice/.git", "/home/alice/.codex/auth.json"} {
		if strings.Contains(text, gone) {
			t.Fatalf("policy names %s", gone)
		}
	}
	for _, kept := range []string{"/home/alice/dotfiles/aws/credentials", "/home/alice/.kube/configs/prod.yaml",
		"/home/alice/.claude/settings.local.json", "/home/alice/.codex/hooks.json"} {
		if !strings.Contains(text, kept) {
			t.Fatalf("policy lost %s:\n%s", kept, text)
		}
	}
	// A hook file name that is a symlink: the file it points to is denied
	// for write opens and truncate, and the link itself cannot be removed or
	// renamed, so no new file can take its name.
	for hook, want := range map[string]string{
		"file_open":     "/home/alice/.cursor/hooks.d/real.json",
		"path_truncate": "/home/alice/.cursor/hooks.d/real.json",
		"path_unlink":   "/home/alice/.cursor/hooks.json",
	} {
		if got := hookValues(*p, hook); !slices.Contains(got, want) {
			t.Fatalf("%s lacks %s: %v", hook, want, got)
		}
	}
	for _, want := range []string{"path_not_usable:/home/alice/.docker/config.json", "path_not_usable:/home/alice/.claude/settings.json"} {
		if !slices.Contains(c.Notes, want) {
			t.Fatalf("no note %s: %v", want, c.Notes)
		}
	}
	// The planted link into another agent's credential is dropped: its name
	// is no value either.
	if got := hookValues(*p, "path_unlink"); slices.Contains(got, "/home/alice/.claude/settings.json") {
		t.Fatalf("path_unlink names a dropped hook file: %v", got)
	}
	rename := hookValues(*p, "path_rename")
	for _, want := range []string{"/home/alice/dotfiles", "/home/alice/dotfiles/aws", "/home/alice/.kube/configs", "/home/alice/.kube",
		"/home/alice/.cursor/hooks.json", "/home/alice/.cursor/hooks.d", "/home/alice/.cursor"} {
		if !slices.Contains(rename, want) {
			t.Fatalf("path_rename lacks %s: %v", want, rename)
		}
	}
}

// A hook folder that is itself a symlink (~/.kiro linked into a dotfiles
// folder): the files are denied where they are, and the link, which no
// open value names, cannot be removed or renamed, nor can the folders the
// files are in. Lint accepts a dentry value whose last part is a link and
// still refuses one with a link before it.
func TestDescendantsSymlinkedHookFolderNamesTheLink(t *testing.T) {
	w := newWorld(t, baseTargets)
	w.fs.mkdir("/home/alice/dotfiles/kiro/hooks")
	w.fs.file("/home/alice/dotfiles/kiro/hooks/defenseclaw.json", 0o600)
	w.fs.symlink("/home/alice/.kiro", "/home/alice/dotfiles/kiro")
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: []string{kernel.ControlAgentHookConfigWrite},
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	for _, note := range c.Notes {
		if strings.HasPrefix(note, "kernel_policy_lint:") {
			t.Fatalf("a selector was dropped: %v", c.Notes)
		}
	}
	for hook, want := range map[string][]string{
		"file_open":     {"/home/alice/dotfiles/kiro/hooks/defenseclaw.json"},
		"path_truncate": {"/home/alice/dotfiles/kiro/hooks/defenseclaw.json"},
		"path_unlink":   {"/home/alice/dotfiles/kiro/hooks/defenseclaw.json", "/home/alice/.kiro"},
		"path_rename":   {"/home/alice/.kiro", "/home/alice/dotfiles/kiro/hooks", "/home/alice/dotfiles/kiro", "/home/alice/dotfiles"},
	} {
		got := hookValues(*p, hook)
		for _, value := range want {
			if !slices.Contains(got, value) {
				t.Fatalf("%s lacks %s: %v", hook, value, got)
			}
		}
	}
	if got := hookValues(*p, "file_open"); slices.Contains(got, "/home/alice/.kiro/hooks/defenseclaw.json") {
		t.Fatalf("file_open names a path through a link: %v", got)
	}
	opts := LintOptions{Homes: []string{"/home/alice"}, FS: w.fs}
	if v := Lint(p.YAML, opts); len(v) != 0 {
		t.Fatalf("lint: %v", v)
	}
	// A dentry value with a link before its last part never matches: refused.
	tp := p.tp
	tp.Spec.LsmHooks = append([]tpLsm(nil), p.tp.Spec.LsmHooks...)
	for h, hook := range tp.Spec.LsmHooks {
		if hook.Hook != "path_unlink" {
			continue
		}
		hook.Selectors = append([]tpSelector(nil), hook.Selectors...)
		sel := hook.Selectors[1]
		sel.MatchArgs = append([]tpMatchArg(nil), sel.MatchArgs...)
		sel.MatchArgs[0].Values = []string{"/home/alice/.kiro/hooks/defenseclaw.json"}
		hook.Selectors[1] = sel
		tp.Spec.LsmHooks[h] = hook
	}
	data, err := render(FamilyDescendants, tp, PolicyEnforce, p.digest)
	if err != nil {
		t.Fatal(err)
	}
	refused := false
	for _, v := range Lint(data, opts) {
		refused = refused || v.Rule == 6
	}
	if !refused {
		t.Fatal("lint accepted a dentry value with a link before its last part")
	}
}

// Every link of a chain under the home is named (~/.cursor/hooks.json to
// ~/dotfiles/cursor/hooks.json, with ~/dotfiles linked to ~/src/dotfiles):
// removing the middle link would free the name too. A chain that leaves the
// home cannot be named and is reported for its catalog name.
func TestDescendantsLinkChainNamesEveryLink(t *testing.T) {
	w := newWorld(t, baseTargets)
	w.fs.mkdir("/home/alice/src/dotfiles/cursor", "/home/alice/.cursor", "/home/alice/real", "/home/alice/.codex")
	w.fs.file("/home/alice/src/dotfiles/cursor/hooks.json", 0o600)
	w.fs.symlink("/home/alice/dotfiles", "src/dotfiles")
	w.fs.symlink("/home/alice/.cursor/hooks.json", "../dotfiles/cursor/hooks.json")
	w.fs.file("/home/alice/real/hooks.json", 0o600)
	w.fs.symlink("/srv/shared/hooks.json", "/home/alice/real/hooks.json")
	w.fs.symlink("/home/alice/.codex/hooks.json", "/srv/shared/hooks.json")
	// A dangling folder link: the hook file would be made where no value
	// names it.
	w.fs.symlink("/home/alice/.kiro", "/home/alice/gone/kiro")
	// A folder link written with a trailing slash is an ordinary link.
	w.fs.mkdir("/home/alice/cfg/copilot/hooks")
	w.fs.file("/home/alice/cfg/copilot/hooks/defenseclaw.json", 0o600)
	w.fs.symlink("/home/alice/.copilot", "/home/alice/cfg/copilot/")
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: []string{kernel.ControlAgentHookConfigWrite},
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	for _, note := range c.Notes {
		if strings.HasPrefix(note, "kernel_policy_lint:") {
			t.Fatalf("a selector was dropped: %v", c.Notes)
		}
	}
	for hook, want := range map[string][]string{
		"file_open":   {"/home/alice/src/dotfiles/cursor/hooks.json", "/home/alice/real/hooks.json"},
		"path_unlink": {"/home/alice/.cursor/hooks.json", "/home/alice/dotfiles", "/home/alice/src/dotfiles/cursor/hooks.json"},
		"path_rename": {"/home/alice/.cursor/hooks.json", "/home/alice/dotfiles", "/home/alice/src/dotfiles/cursor", "/home/alice/src"},
	} {
		got := hookValues(*p, hook)
		for _, value := range want {
			if !slices.Contains(got, value) {
				t.Fatalf("%s lacks %s: %v", hook, value, got)
			}
		}
	}
	for _, name := range []string{"/home/alice/.cursor/hooks.json", "/home/alice/.copilot/hooks/defenseclaw.json"} {
		if slices.Contains(c.Notes, NoteSymlinkedName+":"+name) {
			t.Fatalf("a chain under the home was reported: %v", c.Notes)
		}
	}
	if got := hookValues(*p, "path_unlink"); !slices.Contains(got, "/home/alice/.copilot") {
		t.Fatalf("path_unlink lacks the trailing-slash folder link: %v", got)
	}
	for _, want := range []string{"/home/alice/.codex/hooks.json", "/home/alice/.kiro/hooks/defenseclaw.json"} {
		if !slices.Contains(c.Notes, NoteSymlinkedName+":"+want) {
			t.Fatalf("a link chain to %s that cannot be named was not reported: %v", want, c.Notes)
		}
	}
	if v := Lint(p.YAML, LintOptions{Homes: []string{"/home/alice"}, FS: w.fs}); len(v) != 0 {
		t.Fatalf("lint: %v", v)
	}
}

// Delete and truncate hooks are a descendants policy's only: lint refuses
// them in a controls policy.
func TestLintRefusesUnlinkOutsideDescendants(t *testing.T) {
	w := newWorld(t, baseTargets)
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: []string{kernel.ControlAgentHookConfigWrite},
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	tp := p.tp
	tp.Metadata.Name = strings.Replace(tp.Metadata.Name, "descendants", "controls", 1)
	data, err := render(FamilyControls, tp, PolicyEnforce, p.digest)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]bool{}
	for _, v := range Lint(data, LintOptions{Homes: []string{"/home/alice"}, FS: w.fs}) {
		if v.Rule == 5 && v.Hook >= 0 {
			refused[tp.Spec.LsmHooks[v.Hook].Hook] = true
		}
	}
	if !refused["path_unlink"] || !refused["path_truncate"] {
		t.Fatalf("controls family accepted delete or truncate hooks: %v", refused)
	}
}

// A monitor scope names only the homes of the users its anchor follows, so
// twelve enrolled users with one live session stay far under the 512-value
// lists and no selector is dropped; the enrolled users without a session
// name no path.
func TestDescendantsMonitorNamesOnlyAnchoredHomes(t *testing.T) {
	targets := baseTargets
	uids := []int{1001, 1002}
	for i := 0; i < 10; i++ {
		uid := 2001 + i
		targets += fmt.Sprintf("- user: u%d\n  uid: %d\n  user_home: /home/u%d\n  connector: codex\n", uid, uid, uid)
		uids = append(uids, uid)
	}
	w := newWorld(t, targets)
	for _, uid := range uids[2:] {
		w.fs.mkdir(fmt.Sprintf("/home/u%d", uid))
	}
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew), codexProc(5001, 1, 120, 1002))
	c := w.compile(Input{Roots: roots.Roots, OptIn: allOptIn(t),
		Burnin: &Scope{Mode: PolicyMonitor, UIDs: uids}})
	for _, note := range c.Notes {
		if strings.HasPrefix(note, "kernel_policy_lint:") {
			t.Fatalf("a selector was dropped: %v", c.Notes)
		}
	}
	p := findPolicy(c, FamilyDescendantsBurnin)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	rename := hookValues(*p, "path_rename")
	for _, want := range []string{"/home/alice/.aws/credentials", "/home/bob/.aws/credentials"} {
		if !slices.Contains(rename, want) {
			t.Fatalf("path_rename lacks %s: %v", want, rename)
		}
	}
	if text := string(p.YAML); strings.Contains(text, "/home/u20") {
		t.Fatalf("policy names a home no anchored session is in:\n%s", text)
	}
}

// Rule 4 is waived only in the protected state root directly under an
// enrolled home: the same fragment deeper in the home (a project's .claude
// folder) stays refused in a descendants Override, behind the exemption too.
func TestLintWaivesOnlyHomeRootedStateValues(t *testing.T) {
	w := newWorld(t, baseTargets)
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	c := w.compile(Input{Roots: roots.Roots, OptIn: allOptIn(t),
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	p := findPolicy(c, FamilyDescendants)
	if p == nil {
		t.Fatalf("no descendants policy: %v", c.Notes)
	}
	lintAdding := func(value string) []Violation {
		tp := p.tp
		tp.Spec.LsmHooks = append([]tpLsm(nil), p.tp.Spec.LsmHooks...)
		hook := tp.Spec.LsmHooks[0]
		hook.Selectors = append([]tpSelector(nil), hook.Selectors...)
		sel := hook.Selectors[1]
		sel.MatchArgs = append([]tpMatchArg(nil), sel.MatchArgs...)
		sel.MatchArgs[0].Values = append(append([]string(nil), sel.MatchArgs[0].Values...), value)
		hook.Selectors[1] = sel
		tp.Spec.LsmHooks[0] = hook
		data, err := render(FamilyDescendants, tp, PolicyEnforce, p.digest)
		if err != nil {
			t.Fatal(err)
		}
		return Lint(data, LintOptions{Homes: []string{"/home/alice", "/home/bob"}, FS: w.fs})
	}
	refused := func(vs []Violation, fragment string) bool {
		for _, v := range vs {
			if v.Rule == 4 && strings.Contains(v.Message, fragment) {
				return true
			}
		}
		return false
	}
	for _, value := range []string{"/home/alice/work/.claude/x.json", "/home/alice/.claude/.git/config", "/srv/.kube/config"} {
		if vs := lintAdding(value); !refused(vs, value) {
			t.Fatalf("lint waived %s: %v", value, vs)
		}
	}
	if vs := lintAdding("/home/alice/.kube/configs/prod.yaml"); refused(vs, "prod.yaml") {
		t.Fatalf("lint refused a home-rooted .kube path: %v", vs)
	}
}

// A descendants policy's header names the digest of the opt-in selection it
// renders; the built-in policies keep the built-in digest, byte for byte.
func TestDescendantsHeaderNamesTheSelectionDigest(t *testing.T) {
	w := newWorld(t, baseTargets)
	roots := w.roots(nativeProc(4001, 1, 100, 1001, aliceClaudeNew))
	optin := []string{kernel.ControlAgentHookConfigWrite}
	c := w.compile(Input{Roots: roots.Roots, OptIn: optin,
		Controls: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}, Descendants: &Scope{Mode: PolicyEnforce, UIDs: []int{1001}}})
	want := kernel.DigestOf(kernel.Selection{Controls: optin})
	d, ctl := findPolicy(c, FamilyDescendants), findPolicy(c, FamilyControls)
	if d == nil || ctl == nil || want == Digest() {
		t.Fatalf("policies %v %v digest %s", d, ctl, want)
	}
	if !strings.Contains(string(d.YAML), "kernel_policy="+want+"\n") {
		t.Fatalf("descendants header:\n%s", string(d.YAML)[:200])
	}
	if !strings.Contains(string(ctl.YAML), "kernel_policy="+Digest()+"\n") {
		t.Fatalf("controls header:\n%s", string(ctl.YAML)[:200])
	}
	promoted, err := d.withMode(PolicyMonitor)
	if err != nil || !strings.Contains(string(promoted.YAML), "kernel_policy="+want+"\n") {
		t.Fatalf("withMode header: %v", err)
	}
}

// uidMaskPaths reads a deny selector: its uid values, whether it carries the
// write Mask, and its path values.
func uidMaskPaths(sel tpSelector) (uid []string, mask bool, paths []string) {
	// The uid condition is the last one of a deny selector (its argument
	// position differs by hook).
	for i, arg := range sel.MatchArgs {
		switch {
		case arg.Operator == "Mask":
			mask = true
		case i == len(sel.MatchArgs)-1:
			uid = arg.Values
		default:
			paths = append(paths, arg.Values...)
		}
	}
	return uid, mask, paths
}
