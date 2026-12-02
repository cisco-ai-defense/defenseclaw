// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"slices"
	"strings"
	"testing"
)

// TestGAP2452UnionPastTheCapIsUnknown: the POSIX reading of a guessed
// PowerShell call adds its known writes to the Result; past the effect cap
// every reader assumes it appended them anyway and the projection dropped
// them with no unknown, so a protected write past the cap allowed
// (rel-1-0-10:GAP-2452). With no room the effect is dropped and the call
// carries the cap unknown; with room it is added as before, with no unknown.
func TestGAP2452UnionPastTheCapIsUnknown(t *testing.T) {
	const p = `C:\Users\alice\proj\o.txt`
	read := Effect{Kind: KindRead, Target: Target{Type: TargetPath, Path: `C:\Users\alice\proj\in.txt`},
		TargetState: TargetStateKnown, RoleState: RoleStateKnown}
	call := Call{Surface: SurfaceShell, Tool: "shell", Command: "printf x > '" + p + "'"}
	hasLimit := func(r Result) bool {
		for _, u := range r.Unknowns {
			if u.Code == ReasonLimit {
				return true
			}
		}
		return false
	}

	// The POSIX reading fits the cap on its own (a run and a write); the
	// guessed reading already holds the cap.
	full := gap1915Options()
	full.MaxEffects = 2
	other := read
	other.Target.Path = `C:\Users\alice\proj\in2.txt`
	res := Result{Surface: SurfaceShell, Flavor: FlavorWindows, Dialect: DialectPowerShell, Effects: []Effect{read, other}}
	gap1946Union(&res, call, full)
	if len(res.Effects) > full.MaxEffects || !hasLimit(res) {
		t.Errorf("at the cap: %d effects (cap %d), unknowns %+v; want the write dropped and the cap unknown",
			len(res.Effects), full.MaxEffects, res.Unknowns)
	}

	room := gap1915Options()
	res = Result{Surface: SurfaceShell, Flavor: FlavorWindows, Dialect: DialectPowerShell, Effects: []Effect{read}}
	gap1946Union(&res, call, room)
	if !gap1915Has(res, KindWrite, p) || hasLimit(res) {
		t.Errorf("with room: effects %+v unknowns %+v; want the write added and no cap unknown", res.Effects, res.Unknowns)
	}

	// A POSIX reading the walker cut at the cap carries the cap unknown.
	cut := gap1915Options()
	cut.MaxEffects = 3
	res = Result{Surface: SurfaceShell, Flavor: FlavorWindows, Dialect: DialectPowerShell}
	gap1946Union(&res, Call{Surface: SurfaceShell, Tool: "shell",
		Command: "printf a > a.txt; printf b > b.txt; printf c > c.txt"}, cut)
	if len(res.Effects) > cut.MaxEffects || !hasLimit(res) {
		t.Errorf("cut POSIX reading: %d effects, unknowns %+v; want the cap unknown", len(res.Effects), res.Unknowns)
	}
}

// TestEffectCapKeepsTheMutationsItDrops: an effect with no room under the
// effect cap is dropped, and a mutation among them is kept on the Result
// (CapDropped) so a reader can tell a cut that left a write unread from one
// that left only reads; past maxCapDropped the Result says more were dropped.
func TestEffectCapKeepsTheMutationsItDrops(t *testing.T) {
	dropped := func(r Result) []string {
		var out []string
		for _, e := range r.CapDropped {
			out = append(out, string(e.Kind)+" "+e.Target.Path)
		}
		return out
	}

	// The walker's own cap: two effects fit, the third write and the read
	// after it do not.
	cut := Options{Flavor: FlavorPOSIX, Home: "/home/alice", CWD: "/home/alice/proj", MaxEffects: 2}
	res := Extract(Call{Surface: SurfaceShell, Tool: "Bash",
		Command: "printf a > a.txt; printf b > b.txt; printf c > c.txt; cat d.txt"}, cut)
	got := dropped(res)
	if !slices.ContainsFunc(got, func(d string) bool { return strings.HasSuffix(d, "c.txt") }) ||
		slices.ContainsFunc(got, func(d string) bool { return strings.HasSuffix(d, "d.txt") }) || res.CapDroppedMore {
		t.Errorf("walker cut: dropped %q more=%t, want the c.txt write and not the d.txt read", got, res.CapDroppedMore)
	}

	// A cut that drops only reads keeps nothing.
	res = Extract(Call{Surface: SurfaceShell, Tool: "Bash", Command: "printf a > a.txt; cat b.txt c.txt d.txt"}, cut)
	if len(res.CapDropped) != 0 || res.CapDroppedMore {
		t.Errorf("reads past the cap: dropped %q more=%t, want none", dropped(res), res.CapDroppedMore)
	}

	// The POSIX reading of a guessed call: its write with no room is kept.
	const p = `C:\Users\alice\proj\o.txt`
	read := Effect{Kind: KindRead, Target: Target{Type: TargetPath, Path: `C:\Users\alice\proj\in.txt`},
		TargetState: TargetStateKnown, RoleState: RoleStateKnown}
	other := read
	other.Target.Path = `C:\Users\alice\proj\in2.txt`
	full := gap1915Options()
	full.MaxEffects = 2
	res = Result{Surface: SurfaceShell, Flavor: FlavorWindows, Dialect: DialectPowerShell, Effects: []Effect{read, other}}
	gap1946Union(&res, Call{Surface: SurfaceShell, Tool: "shell", Command: "printf x > '" + p + "'"}, full)
	if got := dropped(res); len(got) != 1 || !strings.HasSuffix(got[0], "o.txt") {
		t.Errorf("union at the cap: dropped %q, want the o.txt write", got)
	}

	// Past maxCapDropped the Result marks more.
	var r Result
	for i := 0; i <= maxCapDropped; i++ {
		r.dropAtCap(Effect{Kind: KindWrite, Target: Target{Type: TargetPath, Path: "w.txt"}})
	}
	if len(r.CapDropped) != maxCapDropped || !r.CapDroppedMore {
		t.Errorf("past the bound: %d kept, more=%t", len(r.CapDropped), r.CapDroppedMore)
	}
}
