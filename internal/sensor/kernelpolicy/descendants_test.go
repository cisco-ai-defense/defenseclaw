// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelpolicy

import (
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
		}
	}
	for _, want := range []string{"file_open", "path_link", "path_rename", "path_symlink"} {
		if !hooks[want] {
			t.Fatalf("no %s hook: %v", want, hooks)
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
		data, err := render(FamilyDescendants, tp, PolicyEnforce)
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
	data, err := render(FamilyControls, tp, PolicyEnforce)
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
	off := base
	off.Intent.Controls = nil
	if plan := MakePlan(off); plan.Descendants != nil {
		t.Fatalf("no opt-in plan = %+v", plan)
	}
}
