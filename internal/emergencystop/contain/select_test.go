// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
)

var testNow = time.Unix(1_800_000_000, 0)

func containAll() *emergencystop.Snapshot {
	return snapOf(7, directive("es-contain-all", emergencystop.ModeContain, allScope()))
}

func pids(ts []Target) []int {
	out := make([]int, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.PID)
	}
	return out
}

func TestSelectHighConfidenceRoots(t *testing.T) {
	cases := []struct {
		name      string
		p         Proc
		connector string
	}{
		{"executable", claude(10, 2, 100), "claudecode"},
		{"native install path", proc(10, 2, "2.1.292", "/home/alice/.local/share/claude/versions/2.1.292", "2.1.292", 100), "claudecode"},
		{"absolute agent script", proc(10, 2, "node", "/usr/bin/node", "node /usr/local/bin/codex exec", 100), "codex"},
		{"cursor agent cli", proc(10, 2, "cursor-agent", "/home/alice/.local/bin/cursor-agent", "cursor-agent", 100), "cursor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sel := Select([]Proc{tc.p}, containAll(), testNow, SelectOptions{SelfPID: 999999})
			if len(sel.Targets) != 1 || sel.Targets[0].Connector != tc.connector {
				t.Fatalf("targets = %+v (excluded %v), want one %s root", sel.Targets, sel.Excluded, tc.connector)
			}
			if sel.Targets[0].Mode != emergencystop.ModeContain || sel.Targets[0].DirectiveID != "es-contain-all" {
				t.Fatalf("target decision = %+v", sel.Targets[0])
			}
		})
	}
}

func TestSelectNeverSignalsExcludedRoots(t *testing.T) {
	root := func(mut func(*Proc)) Proc {
		p := claude(10, 2, 100)
		mut(&p)
		return p
	}
	cases := []struct {
		name   string
		p      Proc
		opts   SelectOptions
		reason string
	}{
		{"argv heuristic", proc(10, 2, "python3", "/usr/bin/python3", "python3 -m langchain serve", 100), SelectOptions{}, ExcludeHeuristic},
		{"name-pattern root (not a CLI connector)", proc(10, 2, "aider", "/usr/bin/aider", "aider", 100), SelectOptions{}, ExcludeHeuristic},
		{"cursor ide host", proc(10, 2, "Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor", "Cursor", 100), SelectOptions{}, ExcludeIDEHosted},
		{"copilot language server", proc(10, 2, "copilot-language-server", "/x/copilot-language-server", "copilot-language-server --stdio", 100), SelectOptions{}, ExcludeIDEHosted},
		{"cline ide", proc(10, 2, "cline", "/usr/share/cline/cline", "cline", 100), SelectOptions{}, ExcludeIDEHosted},
		{"relative script", proc(10, 2, "node", "/usr/bin/node", "node ./claude", 100), SelectOptions{}, ExcludeScript},
		{"interpreter in a checkout named after an agent", proc(10, 2, "python3", "/home/alice/src/claude/venv/bin/python3", "python3 app.py", 100), SelectOptions{}, ExcludeHeuristic},
		{"pid 1", root(func(p *Proc) { p.PID, p.PPID = 1, 0 }), SelectOptions{}, ExcludePID1},
		{"uid 0", root(func(p *Proc) { p.UID = u32(0) }), SelectOptions{}, ExcludePrivileged},
		{"windows SYSTEM", root(func(p *Proc) { p.UID, p.SID = nil, "S-1-5-18" }), SelectOptions{}, ExcludePrivileged},
		{"windows LocalService", root(func(p *Proc) { p.UID, p.SID = nil, "S-1-5-19" }), SelectOptions{}, ExcludePrivileged},
		{"service account uid", root(func(p *Proc) { p.UID = u32(990) }), SelectOptions{ExcludeUIDs: []uint32{990}}, ExcludePrivileged},
		{"unverified owner", root(func(p *Proc) { p.UID = nil }), SelectOptions{}, ExcludeOwnerUnverified},
		{"unknown start identity", root(func(p *Proc) { p.StartIdentity = "" }), SelectOptions{}, ExcludeOwnerUnverified},
		{"under a DefenseClaw install root", root(func(p *Proc) { p.Exe = "/opt/defenseclaw/libexec/claude" }), SelectOptions{ExcludeRoots: []string{"/opt/defenseclaw"}}, ExcludeDefenseClaw},
		{"OSS other user", root(func(p *Proc) {}), SelectOptions{OwnUID: u32(2000)}, ExcludeOtherUser},
		{"OSS other SID", root(func(p *Proc) { p.UID, p.SID = nil, "S-1-5-21-1-2-3-1001" }), SelectOptions{OwnSID: "S-1-5-21-1-2-3-1002"}, ExcludeOtherUser},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.opts.SelfPID == 0 {
				tc.opts.SelfPID = 999999
			}
			sel := Select([]Proc{tc.p}, containAll(), testNow, tc.opts)
			if len(sel.Targets) != 0 {
				t.Fatalf("selected %+v; want none", sel.Targets)
			}
			if sel.Excluded[tc.reason] != 1 {
				t.Fatalf("excluded = %v, want %s", sel.Excluded, tc.reason)
			}
		})
	}
}

func TestSelectIgnoresNonAgents(t *testing.T) {
	procs := []Proc{
		proc(10, 2, "node", "/usr/bin/node", "node foo.js", 100),
		proc(11, 2, "bash", "/bin/bash", "-bash", 100),
		proc(12, 2, "vim", "/usr/bin/vim", "vim mcp-server.py", 100),
	}
	sel := Select(procs, containAll(), testNow, SelectOptions{SelfPID: 999999})
	if len(sel.Targets) != 0 || len(sel.Excluded) != 0 {
		t.Fatalf("targets %+v excluded %v; want nothing", sel.Targets, sel.Excluded)
	}
}

func TestSelectTreeTopDownWithChildExclusions(t *testing.T) {
	procs := []Proc{
		proc(900, 1, "sshd", "/usr/sbin/sshd", "sshd: alice", 10),
		proc(901, 900, "bash", "/bin/bash", "-bash", 20),
		claude(10, 901, 100),
		proc(11, 10, "bash", "/bin/bash", "bash -c make", 110),
		proc(12, 11, "make", "/usr/bin/make", "make", 120),
		proc(13, 10, "defenseclaw-hook", "/opt/defenseclaw/bin/defenseclaw-hook", "defenseclaw-hook", 130),
		proc(14, 10, "sudo", "/usr/bin/sudo", "sudo ls", 140),
		proc(15, 14, "ls", "/bin/ls", "ls", 150), // under an excluded node: never reached
		proc(16, 10, "code", "/usr/share/code/code", "code .", 160),
		proc(17, 10, "node", "/usr/bin/node", "node x.js", 50), // started before its "parent": recycled PPID
	}
	other := proc(18, 10, "bash", "/bin/bash", "bash", 180)
	other.UID = u32(1002)
	procs = append(procs, other)

	sel := Select(procs, containAll(), testNow, SelectOptions{SelfPID: 999999})
	got := pids(sel.Targets)
	want := []int{10, 11, 12}
	if len(got) != len(want) {
		t.Fatalf("targets %v (excluded %v), want %v", got, sel.Excluded, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("top-down order %v, want %v", got, want)
		}
	}
	for i, d := range []int{0, 1, 2} {
		if sel.Targets[i].Depth != d {
			t.Fatalf("depths %+v", sel.Targets)
		}
	}
	for reason, n := range map[string]int{ExcludeDefenseClaw: 1, ExcludeSessionRoot: 1, ExcludeIDEHosted: 1, ExcludeChildOwner: 1} {
		if sel.Excluded[reason] != n {
			t.Fatalf("excluded %v; want %s=%d", sel.Excluded, reason, n)
		}
	}
}

func TestSelectNeverSignalsSelfOrAncestors(t *testing.T) {
	procs := []Proc{claude(10, 2, 100), proc(50, 10, "defenseclaw", "/usr/local/bin/defenseclaw", "defenseclaw emergency-stop engage", 200)}
	sel := Select(procs, containAll(), testNow, SelectOptions{SelfPID: 50})
	if len(sel.Targets) != 0 || sel.Excluded[ExcludeSelf] != 1 {
		t.Fatalf("targets %v excluded %v; the caller's agent ancestor must not be signaled", pids(sel.Targets), sel.Excluded)
	}
}

func TestSelectHonorsDirectiveScopeAndMode(t *testing.T) {
	procs := []Proc{claude(10, 2, 100)}
	cases := []struct {
		name string
		snap *emergencystop.Snapshot
		want int
	}{
		{"deny never reaches the process layer", snapOf(1, directive("es-a", emergencystop.ModeDeny, allScope())), 0},
		{"halt never reaches the process layer", snapOf(1, directive("es-a", emergencystop.ModeHalt, allScope())), 0},
		{"other connector", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"codex"}})), 0},
		{"matching connector", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"claudecode"}})), 1},
		{"matching uid", snapOf(1, directive("es-a", emergencystop.ModeTerminate, emergencystop.Scope{Users: []emergencystop.UserSelector{{UID: u32(1001)}}})), 1},
		{"other uid", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Users: []emergencystop.UserSelector{{UID: u32(1002)}}})), 0},
		{"unresolved group never widens", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Groups: []string{"contractors"}})), 0},
		{"unresolved profile never widens", snapOf(1, directive("es-a", emergencystop.ModeTerminate, emergencystop.Scope{Profiles: []string{"restricted"}})), 0},
		{"connector plus unresolved group never widens", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"claudecode"}, Groups: []string{"contractors"}})), 0},
		{"tools-only scope is not applicable", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Tools: []string{"Bash"}})), 0},
		{"invalid store fails closed as deny", emergencystop.InvalidSnapshot(3, "corrupt"), 0},
		{"disengaged", nil, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sel := Select(procs, tc.snap, testNow, SelectOptions{SelfPID: 999999})
			if len(sel.Targets) != tc.want {
				t.Fatalf("targets %d, want %d", len(sel.Targets), tc.want)
			}
		})
	}
}

func TestSelectNestedRootTakesStricterMode(t *testing.T) {
	snap := snapOf(2,
		directive("es-contain", emergencystop.ModeContain, emergencystop.Scope{Connectors: []string{"claudecode"}}),
		directive("es-term", emergencystop.ModeTerminate, emergencystop.Scope{Connectors: []string{"codex"}}),
	)
	procs := []Proc{claude(10, 2, 100), proc(11, 10, "codex", "/usr/local/bin/codex", "codex", 110)}
	sel := Select(procs, snap, testNow, SelectOptions{SelfPID: 999999})
	modes := map[int]emergencystop.Mode{}
	for _, tgt := range sel.Targets {
		modes[tgt.PID] = tgt.Mode
	}
	if modes[10] != emergencystop.ModeContain || modes[11] != emergencystop.ModeTerminate {
		t.Fatalf("modes %v", modes)
	}
}

func TestProcessLayerActive(t *testing.T) {
	ttl := directive("es-ttl", emergencystop.ModeContain, allScope())
	ttl.ExpiresAtUnix = testNow.Add(10 * time.Minute).Unix()
	cases := []struct {
		name   string
		snap   *emergencystop.Snapshot
		active bool
		expiry bool
	}{
		{"nil", nil, false, false},
		{"deny only", snapOf(1, directive("es-a", emergencystop.ModeDeny, allScope())), false, false},
		{"contain tools-only", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Skills: []string{"x"}})), false, false},
		{"contain profiles-only is not applicable", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Profiles: []string{"restricted"}})), false, false},
		{"contain groups-only", snapOf(1, directive("es-a", emergencystop.ModeContain, emergencystop.Scope{Groups: []string{"contractors"}})), true, false},
		{"contain persistent", containAll(), true, false},
		{"contain ttl", snapOf(1, ttl), true, true},
		{"invalid", emergencystop.InvalidSnapshot(1, "x"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			active, exp := ProcessLayerActive(tc.snap, testNow)
			if active != tc.active || exp.IsZero() == tc.expiry {
				t.Fatalf("active=%v expiry=%v", active, exp)
			}
		})
	}
	expired := ttl
	expired.ExpiresAtUnix = testNow.Add(-time.Second).Unix()
	if active, _ := ProcessLayerActive(snapOf(1, expired), testNow); active {
		t.Fatal("an expired directive must not keep the process layer active")
	}
}

// groupFacts resolves alice (uid 1001) into contractors and bob (uid 1002)
// into staff; any other owner fails to resolve.
func groupFacts(calls *int) func(Identity, string) SubjectFacts {
	return func(id Identity, _ string) SubjectFacts {
		*calls++
		switch {
		case id.UID != nil && *id.UID == 1001:
			return SubjectFacts{Groups: []string{"Contractors", "alice"}, GroupsResolved: true}
		case id.UID != nil && *id.UID == 1002:
			return SubjectFacts{Groups: []string{"staff", "bob"}, GroupsResolved: true}
		}
		return SubjectFacts{}
	}
}

// A --group (or --profile) scoped contain/terminate must reach only that
// group's members on a multi-user host, never every user's agents.
func TestSelectGroupScopeTargetsOnlyMembers(t *testing.T) {
	alice := claude(10, 2, 100)
	bob := claude(20, 2, 200)
	bob.UID, bob.User = u32(1002), "bob"
	carol := claude(30, 2, 300)
	carol.UID, carol.User = u32(1003), "carol" // groups cannot be resolved
	procs := []Proc{alice, bob, carol}
	groups := snapOf(1, directive("es-grp", emergencystop.ModeTerminate, emergencystop.Scope{Groups: []string{"contractors"}}))

	calls := 0
	sel := Select(procs, groups, testNow, SelectOptions{SelfPID: 999999, Facts: groupFacts(&calls)})
	if got := pids(sel.Targets); len(got) != 1 || got[0] != 10 {
		t.Fatalf("group-scoped targets %v; want only alice's agent (10)", got)
	}
	if calls != 3 {
		t.Fatalf("facts calls %d; want one per owner", calls)
	}

	// No resolver (Windows): the group-scoped directive selects nobody.
	if sel := Select(procs, groups, testNow, SelectOptions{SelfPID: 999999}); len(sel.Targets) != 0 {
		t.Fatalf("group-scoped directive without a groups resolver selected %v", pids(sel.Targets))
	}

	// A profile is never resolved by the process layer: nobody is selected,
	// even with a groups resolver.
	profiles := snapOf(1, directive("es-prof", emergencystop.ModeContain, emergencystop.Scope{Profiles: []string{"restricted"}}))
	if sel := Select(procs, profiles, testNow, SelectOptions{SelfPID: 999999, Facts: groupFacts(&calls)}); len(sel.Targets) != 0 {
		t.Fatalf("profile-scoped directive selected %v", pids(sel.Targets))
	}

	// All/connector/user stops never consult the resolver.
	calls = 0
	if sel := Select(procs, containAll(), testNow, SelectOptions{SelfPID: 999999, Facts: groupFacts(&calls)}); len(sel.Targets) != 3 || calls != 0 {
		t.Fatalf("contain-all targets %v facts calls %d; want 3 targets and no lookup", pids(sel.Targets), calls)
	}
}

func TestEngineGroupScopedStopLeavesOtherUsersRunning(t *testing.T) {
	alice := claude(10, 2, 100)
	bob := claude(20, 2, 200)
	bob.UID, bob.User = u32(1002), "bob"
	h := newFakeHost(alice, bob)
	clock := &fakeClock{now: testNow}
	snap := snapOf(4, directive("es-grp", emergencystop.ModeContain, emergencystop.Scope{Groups: []string{"contractors"}}))

	// Without a groups resolver the directive is not applicable: nothing is
	// signaled and the layer reports no mode.
	e := newEngine(t, h, clock)
	rep, err := e.Sweep(context.Background(), snap)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.ops) != 0 || rep.Mode != "" {
		t.Fatalf("unresolvable group stop signaled %v (mode %q)", h.ops, rep.Mode)
	}

	calls := 0
	e = newEngine(t, h, clock)
	e.Select.Facts = groupFacts(&calls)
	if _, err := e.Sweep(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if frozen := h.opsOf("freeze"); len(frozen) == 0 || h.frozen[20] || !h.frozen[10] {
		t.Fatalf("freeze ops %v frozen %v; want alice (10) frozen and bob (20) untouched", frozen, h.frozen)
	}
	for _, op := range h.ops {
		if strings.HasSuffix(op, ":20") {
			t.Fatalf("bob's agent was signaled: %v", h.ops)
		}
	}
}

func TestCompareStartForms(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"100", "200", -1},
		{"1700000000.000002", "1700000000.000001", 1},
		{"133000000000000000", "133000000000000000", 0},
	} {
		if got, ok := compareStart(tc.a, tc.b); !ok || got != tc.want {
			t.Fatalf("compareStart(%s,%s)=%d,%v", tc.a, tc.b, got, ok)
		}
	}
	if _, ok := compareStart("", "1"); ok {
		t.Fatal("unknown start must not order")
	}
}
