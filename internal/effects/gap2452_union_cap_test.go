// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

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
