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
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

// Decoy users and binaries only.
const (
	sharedClaude = "/usr/local/bin/claude"
	sharedCodex  = "/usr/local/bin/codex"
	aliceLaunch  = "/home/alice/.local/bin/claude"
)

const multiUserTargets = `targets:
- user: alice
  uid: 1001
  user_home: /home/alice
  connector: claudecode
- user: bob
  uid: 1002
  user_home: /home/bob
  connector: claudecode
- user: bob
  uid: 1002
  user_home: /home/bob
  connector: codex
`

func esUID(uid uint32) emergencystop.UserSelector { return emergencystop.UserSelector{UID: &uid} }

func esDirective(id string, mode emergencystop.Mode, scope emergencystop.Scope) emergencystop.ActiveDirective {
	return emergencystop.ActiveDirective{Directive: emergencystop.Directive{
		Schema: emergencystop.DirectiveSchema, ID: id, Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
		Action: emergencystop.ActionEngage, Mode: mode, Scope: scope,
	}}
}

func esSnapshot(epoch uint64, directives ...emergencystop.ActiveDirective) *emergencystop.Snapshot {
	state := emergencystop.NewEmptyState()
	state.Epoch = epoch
	state.ActiveDirectives = directives
	return emergencystop.CompileSnapshot(state)
}

func esDemand(t *testing.T, epoch uint64, directives ...emergencystop.ActiveDirective) EmergencyDemand {
	t.Helper()
	return EmergencyDemandFromSnapshot(esSnapshot(epoch, directives...), time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
}

func multiUserInput(t *testing.T, demand EmergencyDemand) EmergencyInput {
	t.Helper()
	return EmergencyInput{
		Demand: demand, Enrollment: mustEnrollment(t, multiUserTargets), FS: baseFS(),
		OwnBinaries: []string{"/opt/defenseclaw/bin/defenseclaw-hook", "/opt/defenseclaw/bin/defenseclaw-gateway"},
		Installs: []Install{
			{UID: 1001, Connector: "claudecode", Native: []string{aliceClaudeNew, sharedClaude}, NativeLaunches: []string{aliceLaunch}},
			{UID: 1002, Connector: "claudecode", Native: []string{sharedClaude}},
			{UID: 1002, Connector: "codex", Native: []string{sharedCodex}},
		},
	}
}

func emergencySelectors(t *testing.T, p *Policy) []tpSelector {
	t.Helper()
	if p == nil {
		t.Fatal("no emergency policy")
	}
	if len(p.tp.Spec.LsmHooks) != 1 || p.tp.Spec.LsmHooks[0].Hook != emergencyHook {
		t.Fatalf("emergency hooks %+v", p.tp.Spec.LsmHooks)
	}
	return p.tp.Spec.LsmHooks[0].Selectors
}

func uidCondition(sel tpSelector) (tpMatchArg, bool) {
	for _, arg := range sel.MatchArgs {
		if arg.position() == emergencyUIDArg {
			return arg, true
		}
	}
	return tpMatchArg{}, false
}

func respawnValues(sel tpSelector) []string {
	for _, arg := range sel.MatchArgs {
		if arg.position() == emergencyPathArg {
			return arg.Values
		}
	}
	return nil
}

// lineage and respawn split a compiled policy's denies by form and uid
// condition ("global" for NotEqual 0, else the InMap values).
func emergencyDenies(t *testing.T, p *Policy) (lineage, respawn map[string][]string) {
	t.Helper()
	sels := emergencySelectors(t, p)
	if !isNoPost(sels[0]) || isOverride(sels[0]) {
		t.Fatalf("first selector is not the NoPost exemption: %+v", sels[0])
	}
	lineage, respawn = map[string][]string{}, map[string][]string{}
	for _, sel := range sels[1:] {
		uid, ok := uidCondition(sel)
		if !ok || !isOverride(sel) {
			t.Fatalf("deny without uid condition or Override: %+v", sel)
		}
		key := strings.Join(uid.Values, ",")
		if uid.Operator == "NotEqual" {
			key = "global"
		}
		if len(sel.MatchBinaries) > 0 {
			lineage[key] = sel.MatchBinaries[0].Values
		} else {
			respawn[key] = respawnValues(sel)
		}
	}
	return lineage, respawn
}

// A user-scoped stop never blocks a shared binary for another user: alice's
// sessions are denied new programs through her uid, and only the binaries in
// her own home are respawn-blocked. Bob appears nowhere in the policy.
func TestEmergencyUserScopedStopNeverBlocksSharedBinaryForAnotherUser(t *testing.T) {
	demand := esDemand(t, 7, esDirective("es-alice", emergencystop.ModeTerminate,
		emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(1001)}}))
	out := compileEmergency(multiUserInput(t, demand))
	lineage, respawn := emergencyDenies(t, out.Policy)
	if out.Global || len(lineage) != 1 || len(respawn) != 1 {
		t.Fatalf("groups lineage=%v respawn=%v global=%v", lineage, respawn, out.Global)
	}
	if _, ok := lineage["1001"]; !ok {
		t.Fatalf("lineage deny is not alice's uid only: %v", lineage)
	}
	if !containsStr(lineage["1001"], sharedClaude) || !containsStr(lineage["1001"], aliceClaudeNew) {
		t.Fatalf("alice's running sessions on the shared and her own binary must be denied new programs: %v", lineage["1001"])
	}
	if containsStr(respawn["1001"], sharedClaude) {
		t.Fatalf("a user-scoped stop respawn-blocks the shared binary %s: %v", sharedClaude, respawn["1001"])
	}
	if !containsStr(respawn["1001"], aliceClaudeNew) || !containsStr(respawn["1001"], aliceLaunch) {
		t.Fatalf("alice's own install is not respawn-blocked: %v", respawn["1001"])
	}
	for _, sel := range emergencySelectors(t, out.Policy)[1:] {
		if uid, _ := uidCondition(sel); uid.Operator != "InMap" || strings.Join(uid.Values, ",") != "1001" {
			t.Fatalf("a deny reaches beyond alice: %+v", uid)
		}
	}
	if anyContains(lineage["1001"], "codex") {
		t.Fatalf("bob's codex is in alice's stop: %v", lineage["1001"])
	}
	if !containsStr(out.Notes, NoteEmergencySharedNotRespawn) {
		t.Fatalf("notes %v", out.Notes)
	}
	if violations := Lint(out.Policy.YAML, LintOptions{}); len(violations) != 0 {
		t.Fatalf("lint %v", violations)
	}
}

// A user named by name resolves through the enrollment; a user whose only
// install is the shared binary gets no respawn deny at all.
func TestEmergencyUserByNameWithOnlySharedBinaryHasNoRespawnDeny(t *testing.T) {
	demand := esDemand(t, 8, esDirective("es-bob", emergencystop.ModeContain,
		emergencystop.Scope{Users: []emergencystop.UserSelector{{Name: "Bob"}}, Connectors: []string{"claudecode"}}))
	out := compileEmergency(multiUserInput(t, demand))
	lineage, respawn := emergencyDenies(t, out.Policy)
	if len(respawn) != 0 || len(lineage) != 1 || strings.Join(lineage["1002"], ",") != sharedClaude {
		t.Fatalf("lineage=%v respawn=%v", lineage, respawn)
	}
	if len(emergencySelectors(t, out.Policy)) != 2 {
		t.Fatalf("selectors %d", len(emergencySelectors(t, out.Policy)))
	}
}

// A host-wide stop denies every agent binary, the shared ones included, for
// every user but root.
func TestEmergencyHostWideStopIncludesSharedBinariesExceptRoot(t *testing.T) {
	demand := esDemand(t, 9, esDirective("es-all", emergencystop.ModeTerminate, emergencystop.Scope{All: true}))
	out := compileEmergency(multiUserInput(t, demand))
	lineage, respawn := emergencyDenies(t, out.Policy)
	if !out.Global || len(lineage) != 1 || len(respawn) != 1 {
		t.Fatalf("lineage=%v respawn=%v", lineage, respawn)
	}
	for _, want := range []string{sharedClaude, sharedCodex, aliceClaudeNew} {
		if !containsStr(lineage["global"], want) || !containsStr(respawn["global"], want) {
			t.Fatalf("%s missing: lineage=%v respawn=%v", want, lineage, respawn)
		}
	}
	for _, sel := range emergencySelectors(t, out.Policy)[1:] {
		if uid, _ := uidCondition(sel); uid.Operator != "NotEqual" || strings.Join(uid.Values, ",") != "0" {
			t.Fatalf("host-wide deny does not exclude root: %+v", uid)
		}
	}
}

// A host-wide connector stop and a user stop fill the five selectors, and
// the user group never becomes host-wide.
func TestEmergencyMixedScopesFitFiveSelectorsWithoutCrossGroupWidening(t *testing.T) {
	demand := esDemand(t, 10,
		esDirective("es-codex", emergencystop.ModeTerminate, emergencystop.Scope{Connectors: []string{"codex"}}),
		esDirective("es-alice", emergencystop.ModeContain, emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(1001)}}))
	out := compileEmergency(multiUserInput(t, demand))
	sels := emergencySelectors(t, out.Policy)
	if len(sels) != MaxSelectors {
		t.Fatalf("%d selectors, want %d", len(sels), MaxSelectors)
	}
	lineage, respawn := emergencyDenies(t, out.Policy)
	if strings.Join(lineage["global"], ",") != sharedCodex || strings.Join(respawn["global"], ",") != sharedCodex {
		t.Fatalf("host-wide codex group widened: lineage=%v respawn=%v", lineage, respawn)
	}
	if containsStr(respawn["1001"], sharedClaude) || !containsStr(lineage["1001"], sharedClaude) {
		t.Fatalf("alice group: lineage=%v respawn=%v", lineage, respawn)
	}
	if violations := Lint(out.Policy.YAML, LintOptions{}); len(violations) != 0 {
		t.Fatalf("lint %v", violations)
	}
}

// Two user-scoped directives merge into one uid group (wider within the
// named users, said so), never into a host-wide deny.
func TestEmergencyOverflowWidensWithinNamedUsersOnly(t *testing.T) {
	demand := esDemand(t, 11,
		esDirective("es-alice", emergencystop.ModeContain, emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(1001)}, Connectors: []string{"claudecode"}}),
		esDirective("es-bob", emergencystop.ModeContain, emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(1002)}, Connectors: []string{"codex"}}))
	out := compileEmergency(multiUserInput(t, demand))
	lineage, _ := emergencyDenies(t, out.Policy)
	if out.Global || len(lineage) != 1 || lineage["1001,1002"] == nil {
		t.Fatalf("lineage %v global %v", lineage, out.Global)
	}
	if !containsStr(out.Notes, NoteEmergencyScopeWidened) {
		t.Fatalf("notes %v", out.Notes)
	}
}

// Shells, interpreters and DefenseClaw's own binaries are never denied,
// whatever an install claims; root is never a target.
func TestEmergencyNeverDeniesInterpretersOwnBinariesOrRoot(t *testing.T) {
	demand := esDemand(t, 12, esDirective("es-alice", emergencystop.ModeTerminate,
		emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(1001)}}))
	in := multiUserInput(t, demand)
	in.Installs = []Install{{UID: 1001, Connector: "claudecode",
		Native: []string{"/usr/bin/node", "/usr/bin/python3.11", "/bin/bash", "/opt/defenseclaw/bin/defenseclaw-hook"}}}
	out := compileEmergency(in)
	if out.Policy != nil {
		t.Fatalf("a policy denying interpreters was rendered:\n%s", out.Policy.YAML)
	}
	if !anyContains(out.Notes, NoteEmergencyUnsafeBinary) || !containsStr(out.Notes, ReasonEmergencyNoNativeBinaries) {
		t.Fatalf("notes %v", out.Notes)
	}
	root := compileEmergency(multiUserInput(t, esDemand(t, 13, esDirective("es-root", emergencystop.ModeTerminate,
		emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(0)}}))))
	if root.Policy != nil || !containsStr(root.Notes, NoteEmergencyRootNotDenied) {
		t.Fatalf("root stop: policy=%v notes=%v", root.Policy != nil, root.Notes)
	}
	for _, p := range []string{"/usr/bin/node", "/usr/bin/nodejs", "/usr/bin/node22", "/usr/bin/python3", "/usr/bin/perl5.36",
		"/bin/sh", "/usr/bin/sudo", "/usr/bin/env", "/opt/defenseclaw/bin/defenseclaw"} {
		if !unsafeEmergencyBinary(p) {
			t.Errorf("%s should never be denied", p)
		}
	}
	for _, p := range []string{sharedClaude, aliceClaudeNew, sharedCodex, "/home/alice/.local/bin/nodecli"} {
		if unsafeEmergencyBinary(p) {
			t.Errorf("%s is an agent binary", p)
		}
	}
}

// Only contain and terminate reach the kernel layer, only with kernel among
// the surfaces, and only for scopes it can evaluate without widening.
func TestEmergencyDemandKeepsOnlyKernelApplicableDirectives(t *testing.T) {
	tools := esDirective("es-tools", emergencystop.ModeTerminate, emergencystop.Scope{All: true, Tools: []string{"Bash"}})
	halt := esDirective("es-halt", emergencystop.ModeHalt, emergencystop.Scope{All: true})
	hookOnly := esDirective("es-hook", emergencystop.ModeTerminate, emergencystop.Scope{All: true})
	hookOnly.Directive.Surfaces = []string{"hook"}
	sid := esDirective("es-sid", emergencystop.ModeContain, emergencystop.Scope{Users: []emergencystop.UserSelector{{SID: "S-1-5-21-1"}}})
	kernel := esDirective("es-kernel", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"ClaudeCode"}})
	kernel.Directive.Surfaces = []string{"kernel"}
	demand := esDemand(t, 14, tools, halt, hookOnly, sid, kernel)
	if !demand.Engaged || len(demand.Directives) != 1 || demand.Directives[0].ID != "es-kernel" ||
		strings.Join(demand.Directives[0].Connectors, ",") != "claudecode" {
		t.Fatalf("demand %+v", demand)
	}
	if len(demand.NotApplicable) != 4 || demand.BelowKernel != 1 || demand.StrictestMode() != emergencystop.ModeContain {
		t.Fatalf("not applicable %v below %d", demand.NotApplicable, demand.BelowKernel)
	}
	if d := EmergencyDemandFromSnapshot(emergencystop.InvalidSnapshot(3, "corrupt"), time.Now()); !d.Invalid || d.Active() {
		t.Fatalf("invalid store %+v", d)
	}
	if d := EmergencyDemandFromSnapshot(nil, time.Now()); d.Engaged || d.Active() {
		t.Fatalf("disengaged %+v", d)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	expiring := esDirective("es-ttl", emergencystop.ModeTerminate, emergencystop.Scope{All: true})
	expiring.ExpiresAtUnix = now.Add(time.Minute).Unix()
	snap := esSnapshot(15, expiring)
	if d := EmergencyDemandFromSnapshot(snap, now); !d.Active() || !d.NextExpiry.Equal(now.Add(time.Minute)) {
		t.Fatalf("ttl demand %+v", d)
	}
	if d := EmergencyDemandFromSnapshot(snap, now.Add(2*time.Minute)); d.Active() {
		t.Fatalf("expired directive still active %+v", d)
	}
}

// emergencyFixture is a lint-clean emergency policy body.
func emergencyFixture(t *testing.T) tracingPolicy {
	t.Helper()
	out := compileEmergency(multiUserInput(t, esDemand(t, 20, esDirective("es-all", emergencystop.ModeTerminate, emergencystop.Scope{All: true}))))
	if out.Policy == nil {
		t.Fatalf("no fixture: %v", out.Notes)
	}
	return out.Policy.tp
}

// renderAs names tp for family and renders it in mode.
func renderAs(t *testing.T, family Family, tp tracingPolicy, mode PolicyMode) []byte {
	t.Helper()
	hash, _, err := bodyHash(tp)
	if err != nil {
		t.Fatal(err)
	}
	tp.Metadata.Name = policyName(family, hash)
	data, err := render(family, tp, mode, "")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The exec hook is allowed for the emergency family alone: the same body
// under any other family's name is a rule 5 violation.
func TestEmergencyLintExceptionIsFamilyScoped(t *testing.T) {
	tp := emergencyFixture(t)
	if v := Lint(renderAs(t, FamilyEmergency, tp, PolicyEnforce), LintOptions{}); len(v) != 0 {
		t.Fatalf("emergency policy fails lint: %v", v)
	}
	for _, family := range Families {
		v := Lint(renderAs(t, family, tp, PolicyEnforce), LintOptions{Homes: []string{"/home/alice", "/home/bob"}})
		found := false
		for _, violation := range v {
			if violation.Rule == 5 && strings.Contains(violation.Message, emergencyHook) {
				found = true
			}
		}
		if !found {
			t.Errorf("family %s accepted a %s hook: %v", family, emergencyHook, v)
		}
	}
}

// Every shape lintEmergency forbids, one at a time.
func TestEmergencyLintRefusesEveryOtherShape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rule   int
		mode   PolicyMode
		mutate func(tp *tracingPolicy)
	}{
		{"monitor mode", 8, PolicyMonitor, func(*tracingPolicy) {}},
		{"another hook", 5, PolicyEnforce, func(tp *tracingPolicy) { tp.Spec.LsmHooks[0].Hook = "file_open" }},
		{"a second hook", 5, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks = append(tp.Spec.LsmHooks, tpLsm{Hook: "file_open", Args: fileArgs(true), Selectors: tp.Spec.LsmHooks[0].Selectors})
		}},
		{"a kprobe", 5, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.Kprobes = []tpKprobe{{Call: "tcp_connect", Args: []tpArg{{Index: 0, Type: "sock"}},
				Selectors: []tpSelector{{MatchActions: []tpAction{{Action: "Post"}}}}}}
		}},
		{"more than five selectors", 7, PolicyEnforce, func(tp *tracingPolicy) {
			sels := tp.Spec.LsmHooks[0].Selectors
			for len(tp.Spec.LsmHooks[0].Selectors) <= MaxSelectors {
				tp.Spec.LsmHooks[0].Selectors = append(tp.Spec.LsmHooks[0].Selectors, sels[1])
			}
		}},
		{"sigkill", 3, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchActions = []tpAction{{Action: "Sigkill"}}
		}},
		{"override not -EPERM", 3, PolicyEnforce, func(tp *tracingPolicy) {
			other := -13
			tp.Spec.LsmHooks[0].Selectors[1].MatchActions[0].ArgError = &other
		}},
		{"exemption first is missing", 2, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors = tp.Spec.LsmHooks[0].Selectors[1:]
		}},
		{"exemption of a non-DefenseClaw binary", 6, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[0].MatchArgs[0].Values = []string{"/usr/bin/bash"}
		}},
		{"a second NoPost", 2, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchActions = []tpAction{{Action: "NoPost"}}
		}},
		{"no uid condition", 2, PolicyEnforce, func(tp *tracingPolicy) {
			sel := &tp.Spec.LsmHooks[0].Selectors[1]
			var kept []tpMatchArg
			for _, arg := range sel.MatchArgs {
				if arg.position() != emergencyUIDArg {
					kept = append(kept, arg)
				}
			}
			sel.MatchArgs = kept
		}},
		{"root in the uid map", 2, PolicyEnforce, func(tp *tracingPolicy) {
			sel := &tp.Spec.LsmHooks[0].Selectors[1]
			for i := range sel.MatchArgs {
				if sel.MatchArgs[i].position() == emergencyUIDArg {
					sel.MatchArgs[i] = tpMatchArg{Args: []int{emergencyUIDArg}, Operator: "InMap", Values: []string{"0", "1001"}}
				}
			}
		}},
		{"a uid condition that keeps root", 2, PolicyEnforce, func(tp *tracingPolicy) {
			sel := &tp.Spec.LsmHooks[0].Selectors[1]
			for i := range sel.MatchArgs {
				if sel.MatchArgs[i].position() == emergencyUIDArg {
					sel.MatchArgs[i] = tpMatchArg{Args: []int{emergencyUIDArg}, Operator: "NotEqual", Values: []string{"1001"}}
				}
			}
		}},
		{"not the host pid namespace", 2, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchNamespaces = nil
		}},
		{"a pid anchor", 2, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchPIDs = []tpPIDs{{Operator: "In", FollowForks: true, Values: []int{4242}}}
		}},
		{"lineage without followChildren", 2, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchBinaries[0].FollowChildren = false
		}},
		{"lineage and respawn in one selector", 2, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchArgs = append(tp.Spec.LsmHooks[0].Selectors[1].MatchArgs,
				tpMatchArg{Args: []int{emergencyPathArg}, Operator: "Equal", Values: []string{sharedClaude}})
		}},
		{"a shell in the lineage deny", 4, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchBinaries[0].Values = []string{"/usr/bin/bash"}
		}},
		{"an interpreter in the respawn deny", 4, PolicyEnforce, func(tp *tracingPolicy) {
			sel := &tp.Spec.LsmHooks[0].Selectors[2]
			for i := range sel.MatchArgs {
				if sel.MatchArgs[i].position() == emergencyPathArg {
					sel.MatchArgs[i].Values = []string{"/usr/bin/node"}
				}
			}
		}},
		{"DefenseClaw's own binary denied", 4, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchBinaries[0].Values = []string{"/opt/defenseclaw/bin/defenseclaw-gateway"}
		}},
		{"a prefix respawn match", 6, PolicyEnforce, func(tp *tracingPolicy) {
			sel := &tp.Spec.LsmHooks[0].Selectors[2]
			for i := range sel.MatchArgs {
				if sel.MatchArgs[i].position() == emergencyPathArg {
					sel.MatchArgs[i].Operator = "Prefix"
				}
			}
		}},
		{"an empty binary list", 1, PolicyEnforce, func(tp *tracingPolicy) {
			tp.Spec.LsmHooks[0].Selectors[1].MatchBinaries[0].Values = nil
		}},
		{"wrong arguments", 8, PolicyEnforce, func(tp *tracingPolicy) { tp.Spec.LsmHooks[0].Args = fileArgs(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := emergencyFixture(t)
			tc.mutate(&tp)
			v := Lint(renderAs(t, FamilyEmergency, tp, tc.mode), LintOptions{})
			if !hasRule(v, tc.rule) {
				t.Fatalf("want a rule %d finding, got %v", tc.rule, v)
			}
		})
	}
}

// The emergency policy validates against Tetragon 1.7.0's CRD schema.
func TestEmergencyPolicyMatchesTetragonSchema(t *testing.T) {
	schema := loadPolicySchema(t)
	for _, demand := range []EmergencyDemand{
		esDemand(t, 30, esDirective("es-all", emergencystop.ModeTerminate, emergencystop.Scope{All: true})),
		esDemand(t, 31, esDirective("es-codex", emergencystop.ModeTerminate, emergencystop.Scope{Connectors: []string{"codex"}}),
			esDirective("es-alice", emergencystop.ModeContain, emergencystop.Scope{Users: []emergencystop.UserSelector{esUID(1001)}})),
	} {
		out := compileEmergency(multiUserInput(t, demand))
		if out.Policy == nil {
			t.Fatalf("no policy: %v", out.Notes)
		}
		if err := validateYAML(t, schema, out.Policy.YAML); err != nil {
			t.Fatalf("schema: %v\n%s", err, out.Policy.YAML)
		}
		if !IsDefenseClawName(out.Policy.Name) || !strings.HasPrefix(out.Policy.Name, "defenseclaw-emergency-") {
			t.Fatalf("name %q", out.Policy.Name)
		}
		if family, ok := FamilyOfName(out.Policy.Name); !ok || family != FamilyEmergency {
			t.Fatalf("family of %q = %q %v", out.Policy.Name, family, ok)
		}
	}
}

// emergencyFeed is a test Emergency Stop store.
type emergencyFeed struct {
	mu   sync.Mutex
	snap *emergencystop.Snapshot
}

func (f *emergencyFeed) set(snap *emergencystop.Snapshot) {
	f.mu.Lock()
	f.snap = snap
	f.mu.Unlock()
}

func (f *emergencyFeed) source(now time.Time) EmergencyDemand {
	f.mu.Lock()
	defer f.mu.Unlock()
	return EmergencyDemandFromSnapshot(f.snap, now)
}

func newEmergencyHarness(t *testing.T, intent Intent) (*harness, *emergencyFeed) {
	t.Helper()
	h := newHarness(t, intent, baseTargets)
	feed := &emergencyFeed{}
	h.ctl.cfg.Emergency = feed.source
	h.ctl.cfg.EmergencyOwnBinaries = []string{"/opt/defenseclaw/bin/defenseclaw-hook"}
	return h, feed
}

func stopAll(epoch uint64) *emergencystop.Snapshot {
	return esSnapshot(epoch, esDirective("es-all", emergencystop.ModeTerminate, emergencystop.Scope{All: true}))
}

func (h *harness) emergency() (LoadedPolicy, bool) { return h.tg.find(FamilyEmergency) }

func emergencyConfigured(calls []string) bool {
	return anyContains(calls, "configure:defenseclaw-emergency-")
}

// The emergency policy enforces at once in observe mode, without an approval
// or burn-in, while a pause holds every control in monitor.
func TestEmergencyBypassesObserveAckBurnInAndPause(t *testing.T) {
	for _, intent := range []Intent{observeIntent(), enforceIntent("")} {
		h, feed := newEmergencyHarness(t, intent)
		h.pause(time.Hour)
		feed.set(stopAll(3))
		h.pass()
		lp, ok := h.emergency()
		if !ok || lp.Mode != LoadedEnforce {
			t.Fatalf("%s: emergency policy %+v %v (calls %v)", intent.Mode, lp, ok, h.tg.take())
		}
		st := h.status().Emergency
		if st == nil || st.State != EmergencyEnforcing || st.Epoch != 3 || st.Mode != string(emergencystop.ModeTerminate) || !st.Global {
			t.Fatalf("%s: status %+v", intent.Mode, st)
		}
		if controls, ok := h.tg.find(FamilyControls); ok && controls.Mode == LoadedEnforce {
			t.Fatalf("%s: the controls enforce while paused without approval", intent.Mode)
		}
		h.pass()
		if lp, _ := h.emergency(); lp.Mode != LoadedEnforce || emergencyConfigured(h.tg.take()) {
			t.Fatalf("%s: the pause demoted the emergency policy", intent.Mode)
		}
		h.resume()
	}
}

// failSafe and a failed controls step never demote the emergency policy, and
// a release removes it at once even from a pass that fails.
func TestEmergencyImmuneToFailSafeAndReleasedEvenWhenAPassFails(t *testing.T) {
	h, feed := newEmergencyHarness(t, observeIntent())
	feed.set(stopAll(4))
	h.pass()
	name := ""
	if lp, ok := h.emergency(); ok {
		name = lp.Name
	} else {
		t.Fatal("not loaded")
	}
	h.tg.take()
	h.ctl.failSafe(context.Background(), guard(h.tg, h.intent.Mode, h.ctl.mayTouch), h.tg.agent)
	if lp, ok := h.emergency(); !ok || lp.Mode != LoadedEnforce || emergencyConfigured(h.tg.take()) {
		t.Fatal("failSafe demoted the emergency policy")
	}
	// After a Tetragon restart the observe policy fails to load, so the
	// pass fails and failSafe runs; the emergency policy comes back enforcing.
	h.tg.restart()
	h.tg.loadError = FamilyObserve
	h.pass()
	if lp, ok := h.emergency(); !ok || lp.Mode != LoadedEnforce || !h.has(WarnReconcileFailed) {
		t.Fatalf("failed pass: emergency %+v %v, warnings %v", lp, ok, h.status().Warnings)
	}
	// The release pass fails too (the observe policy still does not load):
	// the emergency policy is removed anyway.
	feed.set(nil)
	h.tg.take()
	h.pass()
	if !h.has(WarnReconcileFailed) {
		t.Fatalf("the release pass was meant to fail: %v", h.status().Warnings)
	}
	if _, ok := h.emergency(); ok {
		t.Fatal("release did not remove the emergency policy")
	}
	if containsStr(h.loadedFile(), name) || h.status().Emergency != nil {
		t.Fatalf("release left a record: loaded %v status %+v", h.loadedFile(), h.status().Emergency)
	}
	if indexOf(h.tg.take(), "delete:"+name) < 0 {
		t.Fatal("no delete call for the released policy")
	}
}

// A TTL'd stop arms the expiry and is removed once it lapses.
func TestEmergencyExpiryRetiresThePolicy(t *testing.T) {
	h, feed := newEmergencyHarness(t, observeIntent())
	directive := esDirective("es-ttl", emergencystop.ModeContain, emergencystop.Scope{All: true})
	directive.ExpiresAtUnix = h.now.Add(time.Minute).Unix()
	feed.set(esSnapshot(5, directive))
	h.pass()
	if _, ok := h.emergency(); !ok {
		t.Fatal("not loaded")
	}
	if wait, ok := h.ctl.emergencyExpiryWait(); !ok || wait < 59*time.Second || wait > time.Minute+time.Second {
		t.Fatalf("expiry wait %v %v", wait, ok)
	}
	h.now = h.now.Add(2 * time.Minute)
	h.pass()
	if _, ok := h.emergency(); ok || h.status().Emergency != nil {
		t.Fatal("an expired stop is still enforced")
	}
	if _, ok := h.ctl.emergencyExpiryWait(); ok {
		t.Fatal("an expiry timer is armed while disengaged")
	}
}

// A Tetragon restart puts the policy back; an operator's delete is honored
// until the epoch changes.
func TestEmergencyRestartReAddsOperatorDeleteHoldsUntilNewEpoch(t *testing.T) {
	h, feed := newEmergencyHarness(t, observeIntent())
	feed.set(stopAll(6))
	h.pass()
	lp, _ := h.emergency()
	h.tg.restart()
	h.tg.take()
	h.pass()
	if again, ok := h.emergency(); !ok || again.Name != lp.Name || countCalls(h.tg.take(), "add:"+lp.Name) != 1 {
		t.Fatal("not put back after a Tetragon restart")
	}
	h.tg.remove(lp.Name)
	h.pass()
	h.pass()
	if _, ok := h.emergency(); ok {
		t.Fatal("an operator's delete was undone")
	}
	if st := h.status().Emergency; st == nil || st.State != EmergencyOverridden || st.Reason != ReasonEmergencyOperatorDeleted || st.OverriddenEpoch != 6 {
		t.Fatalf("status %+v", st)
	}
	feed.set(stopAll(7))
	h.pass()
	if _, ok := h.emergency(); !ok {
		t.Fatal("a new epoch did not load the stop again")
	}
}

// The Tetragon requirements stay: BPF LSM, keep-sensors-on-exit false and
// 1.7.x. An unmet one reports unavailable and loads nothing.
func TestEmergencyKeepsTetragonRequirements(t *testing.T) {
	for _, tc := range []struct {
		name   string
		agent  func(a *Agent)
		reason string
	}{
		{"no bpf lsm", func(a *Agent) { a.LSM = false }, ReasonEmergencyBPFLSMMissing},
		{"lsm unknown", func(a *Agent) { a.LSMKnown = false }, ReasonEmergencyBPFLSMMissing},
		{"persistent sensors", func(a *Agent) { a.KeepSensorsOnExit = true }, ReasonEmergencyPersistentSensors},
		{"tetragon 1.6", func(a *Agent) { a.Version = "1.6.0" }, WarnUnsupportedVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, feed := newEmergencyHarness(t, observeIntent())
			tc.agent(&h.tg.agent)
			feed.set(stopAll(8))
			h.pass()
			if _, ok := h.emergency(); ok {
				t.Fatal("loaded without its requirements")
			}
			if st := h.status().Emergency; st == nil || st.State != EmergencyUnavailable || st.Reason != tc.reason {
				t.Fatalf("status %+v", st)
			}
		})
	}
}

// halt, deny and narrowed scopes are reported not applicable, not loaded.
func TestEmergencyNotApplicableDirectivesLoadNothing(t *testing.T) {
	h, feed := newEmergencyHarness(t, observeIntent())
	feed.set(esSnapshot(9, esDirective("es-halt", emergencystop.ModeHalt, emergencystop.Scope{All: true})))
	h.pass()
	if _, ok := h.emergency(); ok {
		t.Fatal("halt loaded a kernel deny")
	}
	if st := h.status().Emergency; st == nil || st.State != EmergencyNotApplicable || st.Reason != ReasonEmergencyModeNotReached {
		t.Fatalf("status %+v", st)
	}
	feed.set(esSnapshot(10, esDirective("es-tool", emergencystop.ModeTerminate, emergencystop.Scope{All: true, Tools: []string{"Bash"}})))
	h.pass()
	if st := h.status().Emergency; st == nil || st.Reason != ReasonEmergencyScopeNotKernel {
		t.Fatalf("status %+v", st)
	}
}

// consume (the default mode) loads the emergency policy on its own pass,
// keeps it through the retire step and removes it on release; a disengaged
// pass makes no Tetragon call at all.
func TestEmergencyConsumeModeLoadsKeepsAndRetires(t *testing.T) {
	h, feed := newEmergencyHarness(t, Intent{Mode: ModeConsume, BurnIn: DefaultBurnIn})
	ctx := context.Background()
	h.ctl.emergencyRetirePass(ctx, "test")
	if calls := h.tg.take(); len(calls) != 0 {
		t.Fatalf("a disengaged consume pass called Tetragon: %v", calls)
	}
	if _, ok := h.ctl.emergencyRetireWait(); ok {
		t.Fatal("a timer is armed while disengaged")
	}
	feed.set(stopAll(11))
	h.ctl.emergencyRetirePass(ctx, "test")
	lp, ok := h.emergency()
	if !ok || lp.Mode != LoadedEnforce {
		t.Fatalf("consume did not load the emergency policy: %v", h.tg.take())
	}
	if _, ok := h.ctl.emergencyRetireWait(); !ok {
		t.Fatal("no re-check timer while engaged")
	}
	// A controls policy a previous mode left behind is retired; the
	// emergency policy is kept.
	stale := "defenseclaw-controls-0a1b2c3d"
	h.tg.addForeign(stale)
	if err := writeLoaded(h.dirs, append(h.loadedFile(), stale)); err != nil {
		t.Fatal(err)
	}
	h.ctl.reloadRecord()
	if h.ctl.retirable() != 1 {
		t.Fatalf("retirable %d", h.ctl.retirable())
	}
	if err := h.ctl.retireOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.emergency(); !ok {
		t.Fatal("the retire step removed an engaged emergency policy")
	}
	if containsStr(h.tg.names(), stale) || !containsStr(h.loadedFile(), lp.Name) {
		t.Fatalf("retire: tetragon %v loaded %v", h.tg.names(), h.loadedFile())
	}
	feed.set(nil)
	h.ctl.emergencyRetirePass(ctx, "test")
	if _, ok := h.emergency(); ok || len(h.loadedFile()) != 0 || h.status().Emergency != nil {
		t.Fatalf("release in consume: tetragon %v loaded %v", h.tg.names(), h.loadedFile())
	}
	if emergencyConfigured(h.tg.take()) {
		t.Fatal("consume configured a policy")
	}
}

// Off never adds the policy and reports why.
func TestEmergencyOffModeIsUnavailable(t *testing.T) {
	h, feed := newEmergencyHarness(t, Intent{Mode: ModeOff})
	feed.set(stopAll(12))
	h.ctl.emergencyRetirePass(context.Background(), "test")
	if calls := h.tg.take(); len(calls) != 0 {
		t.Fatalf("off called Tetragon: %v", calls)
	}
	if st := h.status().Emergency; st == nil || st.State != EmergencyUnavailable || st.Reason != ReasonEmergencyModeOff {
		t.Fatalf("status %+v", st)
	}
}

// consume's guard adds emergency-family policies only and never configures.
func TestEmergencyConsumeGuardAddsEmergencyOnly(t *testing.T) {
	h, _ := newEmergencyHarness(t, observeIntent())
	g := guardEmergency(h.tg, func(string) bool { return true })
	controls := h.w.compile(Input{Observe: true})
	if len(controls.Policies) == 0 {
		t.Fatal("no observe policy to try")
	}
	if err := g.AddTracingPolicy(context.Background(), controls.Policies[0].YAML); !errors.Is(err, ErrRPCNotAllowed) {
		t.Fatalf("consume guard added a %s policy: %v", controls.Policies[0].Family, err)
	}
	out := compileEmergency(multiUserInput(t, esDemand(t, 13, esDirective("es-all", emergencystop.ModeTerminate, emergencystop.Scope{All: true}))))
	if err := g.AddTracingPolicy(context.Background(), out.Policy.YAML); err != nil {
		t.Fatalf("consume guard refused the emergency policy: %v", err)
	}
	if err := g.ConfigureTracingPolicy(context.Background(), out.Policy.Name, PolicyMonitor); !errors.Is(err, ErrRPCNotAllowed) {
		t.Fatalf("consume guard configured: %v", err)
	}
}

// A poke wakes the loop at once, in consume and in observe.
func TestEmergencyPokeWakesTheLoop(t *testing.T) {
	for _, intent := range []Intent{{Mode: ModeConsume, BurnIn: DefaultBurnIn}, observeIntent()} {
		h, feed := newEmergencyHarness(t, intent)
		h.ctl.cfg.Intervals.Reconcile = time.Hour // only the poke can wake it
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = h.ctl.Run(ctx)
		}()
		feed.set(stopAll(14))
		h.ctl.Poke()
		waitUntil(t, string(intent.Mode)+": emergency policy loaded on poke", func() bool { _, ok := h.emergency(); return ok })
		feed.set(nil)
		h.ctl.Poke()
		waitUntil(t, string(intent.Mode)+": emergency policy removed on poke", func() bool { _, ok := h.emergency(); return !ok })
		cancel()
		<-done
	}
}

// emergency_stop.layers.kernel: off leaves the helper without an Emergency
// Stop source; the helper's first pass retires the emergency policy an
// earlier run loaded, even while the store is still engaged.
func TestEmergencyLayerOffRetiresTheLoadedPolicy(t *testing.T) {
	h, feed := newEmergencyHarness(t, observeIntent())
	feed.set(stopAll(8))
	h.pass()
	lp, ok := h.emergency()
	if !ok {
		t.Fatal("not loaded")
	}
	h.tg.take()
	h.ctl.cfg.Emergency = nil // the helper restarted with the layer off
	h.pass()
	if _, ok := h.emergency(); ok {
		t.Fatal("the kernel layer is off but the emergency policy is still loaded")
	}
	if h.status().Emergency != nil {
		t.Fatalf("the kernel layer is off but status reports %+v", h.status().Emergency)
	}
	if indexOf(h.tg.take(), "delete:"+lp.Name) < 0 {
		t.Fatal("no delete call for the retired emergency policy")
	}
	h.pass()
	if emergencyConfigured(h.tg.take()) {
		t.Fatal("a helper with the kernel layer off added an emergency policy")
	}
}

func TestEmergencyKernelLayerOffReadsOnlyOff(t *testing.T) {
	lookup := func(value string, set bool) func(string) (string, bool) {
		return func(name string) (string, bool) {
			if name != EnvEmergencyStopKernelLayer || !set {
				return "", false
			}
			return value, true
		}
	}
	for _, tc := range []struct {
		value string
		set   bool
		off   bool
	}{
		{"off", true, true},
		{" OFF ", true, true},
		{"auto", true, false},
		{"", true, false},
		{"disabled", true, false}, // malformed keeps the layer on
		{"", false, false},
	} {
		if got := EmergencyKernelLayerOff(lookup(tc.value, tc.set)); got != tc.off {
			t.Fatalf("value %q set=%v: off=%v, want %v", tc.value, tc.set, got, tc.off)
		}
	}
	if EmergencyKernelLayerOff(nil) {
		t.Fatal("no lookup keeps the layer on")
	}
}

// S1 exempts every helper binary DefenseClaw ships.
func TestEmergencyOwnNamesCoverShippedHelpers(t *testing.T) {
	want := []string{
		"defenseclaw", "defenseclaw-hook", "defenseclaw-gateway", "defenseclaw-sensor-helper", "defenseclaw-acp",
		"defenseclaw-hook-guardian", "defenseclaw-hook-guard", "defenseclaw-hook-post", "defenseclaw-hook-user",
		"defenseclaw-actor-hook", "defenseclaw-actor-relay",
	}
	for _, name := range want {
		if !containsStr(DefaultEmergencyOwnNames, name) {
			t.Fatalf("DefaultEmergencyOwnNames lacks %s", name)
		}
	}
	own := EmergencyOwnBinaries(nil, "/opt/defenseclaw/bin")
	for _, name := range want {
		if !containsStr(own, "/opt/defenseclaw/bin/"+name) {
			t.Fatalf("S1 does not exempt /opt/defenseclaw/bin/%s: %v", name, own)
		}
	}
}
