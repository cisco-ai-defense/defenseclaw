//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

var errFakeFiles = errors.New("fake files unreadable")

// The plan anchors each native agent file on its identity, once per agent
// and file, and records the files and homes in the rule table.
func TestBuildPlanAnchorsOnFileIdentity(t *testing.T) {
	in := catalogPlanInput(t)
	home := in.Homes[1001]
	in.Controls = []string{awsCredID}
	claude := home + "/.local/share/claude/versions/2.1.3"
	in.Installs = append(in.Installs,
		kernelpolicy.Install{UID: 1002, Connector: "codex", Native: []string{"/usr/bin/codex"}},
		kernelpolicy.Install{UID: 1001, Connector: "claudecode", Native: []string{claude}},
	)
	in.Homes[1002] = home
	p, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Anchors) != 2 || len(p.Agents) != 2 {
		t.Fatalf("agents %+v anchors %+v", p.Agents, p.Anchors)
	}
	for _, file := range []string{"/usr/bin/codex", claude} {
		i := slices.IndexFunc(p.Anchors, func(a Anchor) bool { return a.Path == file })
		if i < 0 || p.Anchors[i].File != pathID(file) || !p.Agents[p.Anchors[i].Agent].Exe.Match(file) {
			t.Errorf("anchor for %s: %+v", file, p.Anchors)
		}
	}
	_, rules, err := planArtifacts(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"version":2`, `"path":"/usr/bin/codex"`, `"agent":"usr/bin/codex","connector":"codex"`,
		`"homes":["` + home + `"]`, `"protected":[`, `{"home":"` + home + `","path":"` + home + `/.aws/credentials"}`} {
		if !strings.Contains(string(rules), want) {
			t.Errorf("rule table lacks %s: %s", want, rules)
		}
	}

	in.Files = fakeFiles{err: errFakeFiles}
	if p, err := BuildPlan(in); err == nil || !strings.Contains(err.Error(), errFakeFiles.Error()) || len(p.Agents) != 0 {
		t.Fatalf("unreadable agent file identity: %+v, %v", p, err)
	}
}

// A home that is the root of its own mount (NFS, autofs, systemd-homed, a
// bind mount) is refused at plan time with the reason, and so is a mount
// root inside a home under a target's names. An install folder that is a
// mount root keeps the names below it (the kernel sees only those).
func TestBuildPlanRefusesMountRootHomes(t *testing.T) {
	in := catalogPlanInput(t)
	home := in.Homes[1001]
	in.Controls = []string{awsCredID}
	in.Files = fakeFiles{mounts: map[string]bool{home: true}}
	p, err := BuildPlan(in)
	if err == nil || !strings.Contains(err.Error(), "home "+home+" is the root of its own mount") || len(p.Agents)+len(p.Targets) != 0 {
		t.Fatalf("mount-root home: %+v, %v", p, err)
	}

	in.Files = fakeFiles{mounts: map[string]bool{home + "/.aws": true}}
	if p, err := BuildPlan(in); err == nil || !strings.Contains(err.Error(), home+"/.aws is the root of its own mount inside home") ||
		len(p.Targets) != 0 {
		t.Fatalf("mount root inside the home: %+v, %v", p, err)
	}

	// Benign twin: the folder of homes as its own mount (a separate /home
	// partition) changes nothing.
	in.Files = fakeFiles{mounts: map[string]bool{filepath.Dir(home): true, "/": true}}
	want, err := BuildPlan(PlanInput{Catalog: in.Catalog, Homes: in.Homes, Installs: in.Installs, FS: in.FS, Controls: in.Controls, Enforce: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := BuildPlan(in)
	if err != nil || !slices.EqualFunc(got.Targets, want.Targets, func(a, b Target) bool { return a.File == b.File && a.Ops == b.Ops }) {
		t.Fatalf("a mount above the home changed the plan: %v", err)
	}

	// /opt/agents is its own mount: the kernel sees bin/codex below it.
	in.Installs = []kernelpolicy.Install{{UID: 1001, Connector: "codex", Native: []string{"/opt/agents/bin/codex"}}}
	in.Files = fakeFiles{mounts: map[string]bool{"/opt/agents": true}}
	p, err = BuildPlan(in)
	if err != nil || len(p.Agents) != 1 || p.Agents[0].Exe.String() != "bin/codex" {
		t.Fatalf("install below a mount root: %+v, %v", p.Agents, err)
	}
	in.Files = fakeFiles{mounts: map[string]bool{"/opt/agents/bin": true}}
	if _, err := BuildPlan(in); err == nil || !strings.Contains(err.Error(), "/opt/agents/bin is the root of its own mount") {
		t.Fatalf("install folder that is a mount root: %v", err)
	}
}

// task is a process as the shield labels it (dc_label): 0 none, root or
// descendant, with the anchoring agent's connector.
type task struct {
	kind      int
	connector uint32
}

const (
	labelNone = iota
	labelRoot
	labelDesc
)

// exec is dc_shield_exec: the planned file under its agent's names is a
// root; a root that runs anything else is a descendant.
func (p Policy) exec(t task, file string, id FileID) task {
	if connector, ok := p.Anchored(file, id); ok {
		return task{labelRoot, connector}
	}
	if t.kind == labelRoot {
		t.kind = labelDesc
	}
	return t
}

// fork is dc_shield_task_alloc for a new process.
func fork(t task) task {
	if t.kind == labelNone {
		return t
	}
	return task{labelDesc, t.connector}
}

// refused is verdict: only a descendant is covered.
func (p Policy) refused(t task, file string, op Op) bool {
	if t.kind != labelDesc {
		return false
	}
	for _, target := range p.Targets {
		if target.Ops&op != 0 && target.Connectors&t.connector != 0 && target.File.Match(file) {
			return target.Enforce
		}
	}
	return false
}

// A descendant that forges the agent (a copy under the agent's names) stays
// a descendant and its credential read is refused; a hard link of the real
// binary is the agent; a nested real agent is a root that keeps its own
// credential reads, and its children are covered again.
func TestShieldLineageForgeHardLinkNested(t *testing.T) {
	p, home := shieldPlan(t)
	creds := home + "/.aws/credentials"
	codex := "/usr/bin/codex"
	agent := p.exec(task{}, codex, pathID(codex))
	if agent.kind != labelRoot || p.refused(agent, creds, OpOpenRead) {
		t.Fatalf("the agent itself: %+v", agent)
	}
	child := fork(agent)
	if !p.refused(child, creds, OpOpenRead) {
		t.Fatal("the agent's child read the credentials")
	}
	if p.refused(child, home+"/notes.txt", OpOpenRead) {
		t.Fatal("benign twin: the child's read of another file was refused")
	}
	forge := "/tmp/w/usr/bin/codex"
	if forged := p.exec(fork(child), forge, pathID(forge)); forged.kind != labelDesc || !p.refused(forged, creds, OpOpenRead) {
		t.Fatalf("a forged copy became the agent: %+v", forged)
	}
	if linked := p.exec(fork(child), "/tmp/h/usr/bin/codex", pathID(codex)); linked.kind != labelRoot {
		t.Fatalf("a hard link of the agent is the agent: %+v", linked)
	}
	nested := p.exec(fork(child), codex, pathID(codex))
	if nested.kind != labelRoot || p.refused(nested, creds, OpOpenRead) {
		t.Fatalf("the nested real agent lost its own credential reads: %+v", nested)
	}
	if !p.refused(fork(nested), creds, OpOpenRead) {
		t.Fatal("the nested agent's child read the credentials")
	}
	if other := p.exec(nested, "/usr/bin/cat", pathID("/usr/bin/cat")); other.kind != labelDesc || !p.refused(other, creds, OpOpenRead) {
		t.Fatalf("an agent root that runs another program stays covered: %+v", other)
	}
}

// Status and verify say the build is stale when a planned agent file was
// replaced or is gone, when the resolver finds an agent file the build does
// not anchor (an update, or a hard link under names the agent's pattern does
// not match, or one resolved for another connector), when a home became a
// mount root, and when a folder that a target's or an agent's names cross
// became one after the build.
func TestPlanStale(t *testing.T) {
	p, home := shieldPlan(t)
	claude := home + "/.local/share/claude/versions/2.1.3"
	table := planRuleTable(t, p)
	if len(table.Protected) == 0 || len(table.Anchors) != 3 || table.Anchors[0].Agent == "" || table.Anchors[0].Connector == "" {
		t.Fatalf("rule table: %+v", table)
	}
	installs := []kernelpolicy.Install{
		{UID: 1001, Connector: "codex", Native: []string{"/usr/bin/codex"}},
		{UID: 1001, Connector: "claudecode", Native: []string{claude}},
		{UID: 1001, Connector: "copilot", Entries: []string{"/apps/copilot.js"}},
	}
	codexID := map[string]FileID{"/srv/usr/bin/codex": pathID("/usr/bin/codex"), "/opt/codex": pathID("/usr/bin/codex")}
	for name, c := range map[string]struct {
		files    fakeFiles
		installs []kernelpolicy.Install
	}{
		"current": {fakeFiles{}, installs},
		// A hard link under the agent's names is the agent.
		"hard link, same names": {fakeFiles{ids: codexID},
			append(slices.Clone(installs), kernelpolicy.Install{UID: 1001, Connector: "codex", Native: []string{"/srv/usr/bin/codex"}})},
		"mount above the home":    {fakeFiles{mounts: map[string]bool{filepath.Dir(home): true}}, installs},
		"mount beside the target": {fakeFiles{mounts: map[string]bool{home + "/projects": true}}, installs},
	} {
		if got := PlanStale(table, c.files, c.installs); len(got) != 0 {
			t.Errorf("benign %s: stale %v", name, got)
		}
	}

	updated := home + "/.local/share/claude/versions/2.1.4"
	for name, c := range map[string]struct {
		files    fakeFiles
		installs []kernelpolicy.Install
		want     string
	}{
		"replaced": {fakeFiles{ids: map[string]FileID{"/usr/bin/codex": {Dev: testDev, Ino: 7}}}, installs[:1],
			"agent file /usr/bin/codex was replaced"},
		"update": {fakeFiles{}, append(slices.Clone(installs), kernelpolicy.Install{UID: 1001, Connector: "claudecode", Native: []string{updated}}),
			"agent file " + updated + " is not in the shield's policy"},
		"gone": {fakeFiles{err: errFakeFiles}, nil, "agent file /usr/bin/codex: " + errFakeFiles.Error()},
		// The shield checks the names too: a hard link elsewhere is not
		// the agent, and neither is one resolved for another connector.
		"hard link, other names": {fakeFiles{ids: codexID},
			append(slices.Clone(installs), kernelpolicy.Install{UID: 1001, Connector: "codex", Native: []string{"/opt/codex"}}),
			"agent file /opt/codex is not in the shield's policy"},
		"hard link, other connector": {fakeFiles{ids: map[string]FileID{home + "/.opencode/bin/opencode": pathID("/usr/bin/codex")}},
			append(slices.Clone(installs), kernelpolicy.Install{UID: 1001, Connector: "opencode", Native: []string{home + "/.opencode/bin/opencode"}}),
			"agent file " + home + "/.opencode/bin/opencode is not in the shield's policy"},
		"home mount root": {fakeFiles{mounts: map[string]bool{home: true}}, installs, "home " + home + " is now the root of its own mount"},
		"mount inside the home": {fakeFiles{mounts: map[string]bool{home + "/.aws": true}}, installs,
			home + "/.aws inside home " + home + " is now the root of its own mount"},
		"agent folder mount": {fakeFiles{mounts: map[string]bool{"/usr/bin": true}}, installs,
			"agent file /usr/bin/codex does not have the names the shield anchors its agent on"},
	} {
		got := PlanStale(table, c.files, c.installs)
		if !slices.ContainsFunc(got, func(reason string) bool { return strings.HasPrefix(reason, c.want) }) {
			t.Errorf("%s: %v, want %q", name, got, c.want)
		}
	}
	if got := PlanStale(RuleTable{Version: ruleTableVersion}, fakeFiles{}, nil); len(got) != 1 || !strings.Contains(got[0], "names no agent file") {
		t.Errorf("an empty table: %v", got)
	}
	old := RuleTable{Version: ruleTableVersion, Anchors: []AnchorEntry{{Path: "/usr/bin/codex", Dev: testDev, Ino: pathID("/usr/bin/codex").Ino}}}
	if got := PlanStale(old, fakeFiles{}, installs[:1]); !slices.ContainsFunc(got, func(r string) bool { return strings.Contains(r, "names no agent pattern") }) {
		t.Errorf("a table without the agent of its files: %v", got)
	}
}

// planRuleTable is the rule table WritePlan publishes for p, as status reads it.
func planRuleTable(t *testing.T, p Policy) RuleTable {
	t.Helper()
	_, raw, err := planArtifacts(p)
	if err != nil {
		t.Fatal(err)
	}
	var table RuleTable
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	return table
}
