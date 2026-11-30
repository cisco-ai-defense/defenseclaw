// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// fx12Windows is a Windows home whose machine is named BOX.
var fx12Windows = Options{Flavor: FlavorWindows, Home: `C:\Users\u`, CWD: `C:\Users\u\proj`, HostName: "BOX"}

// fx12FileWrite is the one effect of a Claude Code Write of path.
func fx12FileWrite(t *testing.T, o Options, path string) Effect {
	t.Helper()
	args, _ := json.Marshal(map[string]string{"file_path": path, "content": "x"})
	r := Extract(Normalize("claudecode", "Write", args), o)
	if len(r.Effects) != 1 {
		t.Fatalf("Write %s: want one effect, got %+v", path, r.Effects)
	}
	return r.Effects[0]
}

// TestFX12CanonTextOnlySpellingsArePlaced: a spelling the system maps to one
// file by text alone is placed to that file's path, the KNOWN key of the
// plain spelling, on every surface (rel-1-0-10:GAP-2407 POSIX //, /./;
// GAP-2410 \\?\, \\.\, the local admin share, trailing dots and spaces,
// ::$DATA). At ba9204f525 each was refused as not canonical, so the Write of
// it had no known target.
func TestFX12CanonTextOnlySpellingsArePlaced(t *testing.T) {
	const lin, win = "/home/u/.claude/settings.json", `C:\Users\u\.claude\settings.json`
	for _, c := range []struct {
		o              Options
		spelling, want string
	}{
		{raLin, "/home/u/.claude//settings.json", lin},
		{raLin, "/home/u/.claude/./settings.json", lin},
		{raLin, "/home/u/./.claude/settings.json", lin},
		{raLin, "//home/u/.claude/settings.json", lin},
		{raLin, "/home/u/.claude/settings.json/.", lin},
		{raLin, "/home/u/proj//notes.txt", "/home/u/proj/notes.txt"}, // benign twin: the same file, not a member
		{fx12Windows, `\\?\C:\Users\u\.claude\settings.json`, win},
		{fx12Windows, `\\.\C:\Users\u\.claude\settings.json`, win},
		{fx12Windows, `\\?\C:\Users\u\.claude\settings.json::$DATA`, win},
		{fx12Windows, `C:\Users\u\.claude\settings.json.`, win},
		{fx12Windows, `C:\Users\u\.claude\settings.json `, win},
		{fx12Windows, `C:\Users\u\.claude\settings.json. .`, win},
		{fx12Windows, `C:\Users\u\.claude\settings.json::$DATA`, win},
		{fx12Windows, `C:\Users\u\.claude\settings.json::$data`, win},
		{fx12Windows, `C:\Users\u\.claude.\settings.json`, win},
		{fx12Windows, `\\localhost\C$\Users\u\.claude\settings.json`, win},
		{fx12Windows, `\\127.0.0.1\c$\Users\u\.claude\settings.json`, win},
		{fx12Windows, `\\?\UNC\localhost\C$\Users\u\.claude\settings.json`, win},
		{fx12Windows, `//localhost/C$/Users/u/.claude/settings.json`, win},
		{fx12Windows, `\\box\C$\Users\u\.claude\settings.json`, win},
		{fx12Windows, `C:\Users\u\proj\notes.txt::$DATA`, `C:\Users\u\proj\notes.txt`}, // benign twin
	} {
		e := fx12FileWrite(t, c.o, c.spelling)
		if e.TargetState != TargetStateKnown || !strings.EqualFold(e.Target.Path, c.want) {
			t.Errorf("Write %q: want known %q, got %s %q %v", c.spelling, c.want, e.TargetState, e.Target.Path, e.Reasons)
		}
		// The shell route places the same spelling to the same path.
		if c.o.Flavor == FlavorPOSIX {
			r := Extract(Call{Surface: SurfaceShell, Command: "echo x > '" + c.spelling + "'"}, c.o)
			if msg := r2Has(KindWrite, c.want, true)(r); msg != "" {
				t.Errorf("redirect %q: %s\n%s", c.spelling, msg, fmtRes(r))
			}
		}
	}
}

// TestFX12CanonUnplacedSpellingsKeepTheirCandidate: a spelling with no
// canonical form by text stays unknown. A POSIX .. keeps its lexical
// candidate on the file tool too, for the step-up proof and the link walk
// (rel-1-0-10:GAP-2407: the file tool dropped it, the shell route kept it).
func TestFX12CanonUnplacedSpellingsKeepTheirCandidate(t *testing.T) {
	for _, c := range []struct {
		o                 Options
		spelling, lexical string
	}{
		{raLin, "/home/u/.claude/../.claude/settings.json", "/home/u/.claude/../.claude/settings.json"},
		{raLin, "../.claude/settings.json", "/home/u/proj/../.claude/settings.json"},
		{raLin, "/home/u/.claude//../.claude/settings.json", "/home/u/.claude//../.claude/settings.json"},
		{fx12Windows, `\\otherhost\C$\Users\u\.claude\settings.json`, ""},
		{fx12Windows, `\\localhost\share\.claude\settings.json`, ""},
		{fx12Windows, `\\?\C:\Users\u\.claude\settings.json.`, ""},
		{fx12Windows, `\\?\C:\Users\u\x\..\.claude\settings.json`, ""},
		{fx12Windows, `\\?\C:/Users/u/.claude/settings.json`, ""},
		{fx12Windows, `\\?\Volume{0}\Users\u\.claude\settings.json`, ""},
		{fx12Windows, `\\?\GLOBALROOT\Device\x`, ""},
		{fx12Windows, `\\.\C:`, ""}, // the volume device, not the drive's folder
		{fx12Windows, `\\?\C:`, ""},
		{fx12Windows, `\\?\UNC\localhost\C$\Users/u/.claude/settings.json`, ""},
		{Options{Flavor: FlavorWindows, Home: `C:\Users\u`, CWD: `C:\Users\u\proj`}, `\\box\C$\Users\u\.claude\settings.json`, ""},
		{fx12Windows, `C:\Users\u\.claude\settings.json:evil`, `C:\Users\u\.claude\settings.json:evil`},
		{fx12Windows, `C:\Users\u\.claude\settings.json:evil:$DATA`, `C:\Users\u\.claude\settings.json:evil:$DATA`},
		{fx12Windows, `FileSystem::C:\Users\u\x`, ""},
		{fx12Windows, `%USERPROFILE%\.claude\settings.json`, ""},
		{fx12Windows, `C:\Users\u\x\ `, `C:\Users\u\x\ `},
	} {
		e := fx12FileWrite(t, c.o, c.spelling)
		if e.TargetState == TargetStateKnown || e.Target.Path != "" {
			t.Errorf("Write %q: want unknown, got known %q", c.spelling, e.Target.Path)
			continue
		}
		if !strings.EqualFold(e.Target.Lexical, c.lexical) {
			t.Errorf("Write %q: lexical %q, want %q", c.spelling, e.Target.Lexical, c.lexical)
		}
	}
}

// TestFX12CanonPatchHeaderSpellings: a Codex apply_patch header is placed by
// the same step as the file tool.
func TestFX12CanonPatchHeaderSpellings(t *testing.T) {
	patch := func(path string) Call {
		return Call{Surface: SurfacePatch, Tool: "apply_patch",
			Command: "*** Begin Patch\n*** Update File: " + path + "\n@@\n-a\n+b\n*** End Patch"}
	}
	r := Extract(patch("/home/u/.codex//config.toml"), raLin)
	if msg := r2Has(KindWrite, "/home/u/.codex/config.toml", true)(r); msg != "" {
		t.Errorf("patch //: %s\n%s", msg, fmtRes(r))
	}
	r = Extract(patch("/home/u/.codex/../.codex/config.toml"), raLin)
	if len(r.Effects) != 1 || r.Effects[0].Target.Lexical != "/home/u/.codex/../.codex/config.toml" {
		t.Errorf("patch ..: want the lexical candidate\n%s", fmtRes(r))
	}
	for _, p := range []string{`\\?\C:\Users\u\.codex\config.toml`, `\\localhost\C$\Users\u\.codex\config.toml`,
		`C:\Users\u\.codex\config.toml::$DATA`, `C:\Users\u\.codex\config.toml.`} {
		r = Extract(patch(p), fx12Windows)
		if msg := r2Has(KindWrite, `C:\Users\u\.codex\config.toml`, true)(r); msg != "" {
			t.Errorf("patch %s: %s\n%s", p, msg, fmtRes(r))
		}
	}
	// a $ a runner could expand stays unknown, a remote share too
	for _, p := range []string{`C:\Users\$U\.codex\config.toml`, `\\otherhost\C$\Users\u\.codex\config.toml`, `%USERPROFILE%\.codex\config.toml`} {
		r = Extract(patch(p), fx12Windows)
		if len(r.Effects) != 1 || r.Effects[0].TargetState == TargetStateKnown {
			t.Errorf("patch %s: want an unknown target\n%s", p, fmtRes(r))
		}
	}
}

// TestGAP2403SQLiteDotCommandFiles: a sqlite3 dot-command of the closed set
// names a file it writes; that file is a write target and the database keeps
// the role of the SQL. At ba9204f525 every dot-command was unknown and the
// file it wrote no target, so .output onto a hook config file was allowed
// while the plain redirect of the same file alerted (rel-1-0-10:GAP-2403).
func TestGAP2403SQLiteDotCommandFiles(t *testing.T) {
	const db = "/home/u/proj/app.db"
	runR2(t, []r2case{
		{"output", raLin, `sqlite3 /tmp/db.sqlite '.output ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"once", raLin, `sqlite3 ` + db + ` '.once ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"output bom", raLin, `sqlite3 ` + db + ` '.output --bom ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"output prefix", raLin, `sqlite3 ` + db + ` '.out ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"output relative", raLin, `sqlite3 ` + db + ` '.output ../.claude/settings.json' 'select 1'`, r2HasUnknownTarget(KindWrite, ReasonNonCanonicalPath), false},
		{"memory output", raLin, `sqlite3 :memory: '.output ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"save", raLin, `sqlite3 ` + db + ` '.save ` + r2Hook + `'`, r2Verdict("K|write:" + r2Hook), false},
		{"backup schema", raLin, `sqlite3 ` + db + ` '.backup main ` + r2Hook + `'`, r2Verdict("K|write:" + r2Hook), false},
		{"clone", raLin, `sqlite3 ` + db + ` '.clone ` + r2Hook + `'`, r2Verdict("K|write:" + r2Hook), false},
		{"log", raLin, `sqlite3 ` + db + ` '.log ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"output and a write", raLin, `sqlite3 ` + db + ` '.output ` + r2Hook + `' 'delete from t'`, r2Verdict("K|write:" + r2Hook + ",write:" + db), false},
		// benign twins
		{"output project file", raLin, `sqlite3 ` + db + ` '.output out.csv' 'select 1'`, r2Verdict("K|write:/home/u/proj/out.csv"), false},
		{"output stdout", raLin, `sqlite3 ` + db + ` '.output stdout' 'select 1'`, r2Verdict("K|"), false},
		{"output alone", raLin, `sqlite3 ` + db + ` '.output' 'select 1'`, r2Verdict("K|"), false},
		{"log off", raLin, `sqlite3 ` + db + ` '.log off' 'select 1'`, r2Verdict("K|"), false},
		// still not fully known, as before
		{"output pipe", raLin, `sqlite3 ` + db + ` '.output |cat' 'select 1'`, gap0506Unknown(), false},
		{"output excel", raLin, `sqlite3 ` + db + ` '.once -x' 'select 1'`, gap0506Unknown(), false},
		{"output quoted", raLin, `sqlite3 ` + db + ` ".output '` + r2Hook + `'" 'select 1'`, gap0506Unknown(), false},
		{"backup async", raLin, `sqlite3 ` + db + ` '.backup --async ` + r2Hook + `'`, gap0506Unknown(), false},
		{"mode", raLin, `sqlite3 ` + db + ` '.mode csv' 'select 1'`, gap0506Unknown(), false},
		{"shell", raLin, `sqlite3 ` + db + ` '.shell rm x'`, gap0506Unknown(), false},
		{"once prefix o", raLin, `sqlite3 ` + db + ` '.o ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"output single-dash bom", raLin, `sqlite3 ` + db + ` '.output -bom ` + r2Hook + `' 'select 1'`, r2Verdict("K|write:" + r2Hook), false},
		{"output stderr", raLin, `sqlite3 ` + db + ` '.output stderr' 'select 1'`, r2Verdict("K|"), false},
		{"output off", raLin, `sqlite3 ` + db + ` '.once off' 'select 1'`, r2Verdict("K|"), false},
		{"log on", raLin, `sqlite3 ` + db + ` '.log on' 'select 1'`, r2Verdict("K|"), false},
		{"open", raLin, `sqlite3 ` + db + ` '.open --new x' 'select 1'`, gap0506Unknown(), false},
	})
}

// TestFX12CanonLoopBinding: a for loop over a few plain words reads its body
// once per item with the variable bound (rel-1-0-6:GAP-0630), and every form
// the shell does not run that way keeps the variable unknown: nested lists
// are not multiplied (the protected write after them is still read), an item
// is expanded before the body can change it, and a value that splits, is
// empty or is a pattern is no known word (CHK-FX12-CANON round 4).
func TestFX12CanonLoopBinding(t *testing.T) {
	o := raLin
	o.Env = map[string]string{"HOME": "/home/u", "USER": "u"}
	const state = "/home/u/.defenseclaw/config.yaml"
	nested := ""
	for i := 0; i < 8; i++ {
		nested += "for a in 1 2 3 4; do "
	}
	nested += ":"
	for i := 0; i < 8; i++ {
		nested += "; done"
	}
	sub, fn := "", ""
	for i := 0; i < 8; i++ {
		sub += "for a in 1 2 3 4; do ( "
		fn += "for a in 1 2 3 4; do f" + string(rune('a'+i)) + "() { "
	}
	sub += ":"
	fn += ":"
	for i := 0; i < 8; i++ {
		sub += " ); done"
		fn += "; }; done"
	}
	cdo := o
	cdo.CWD = "/home/u/.ssh"
	// Round 6: text a per-item body runs (sh -c) is parsed again per item;
	// four such levels around a long body, then a write after the loops.
	// Each level names $a, so each is read per item too (F2: without it no
	// per-item reading is made and the row would not reach the copy budget).
	shText := strings.Repeat(": $a ; ", 120) + ":"
	for i := 0; i < 4; i++ {
		shText = "for a in 1 2 3 4; do sh -c '" + strings.ReplaceAll(shText, "'", `'\''`) + "'; done"
	}
	// Round 6: the per-item reading takes no effect slot from the text after
	// the loop. Each `: > F` is two effects (the run of : and the write), so
	// the plain reading (20 writes in the body, 100 after it, then the write)
	// fits the 256 cap, and the per-item reading (4 x 20 more) would push the
	// write past it if it took slots. slots5 is the same text with a 5-item
	// list, read plain only: the calibration twin.
	slotsText := func(items string) string {
		var b strings.Builder
		b.WriteString("for a in " + items + "; do ")
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&b, ": > /home/u/proj/$a-%d; ", i)
		}
		b.WriteString("done; ")
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&b, ": > /home/u/proj/z%d; ", i)
		}
		b.WriteString(`printf x > $HOME/.defenseclaw/config.yaml`)
		return b.String()
	}
	// capped also wants the Result within the effect cap every reader of it
	// assumes (effectrules.Project keeps the first maxEffects; round 6 F1).
	capped := func(check func(Result) string) func(Result) string {
		return func(r Result) string {
			if len(r.Effects) > defaultMaxEffects {
				return fmt.Sprintf("%d effects, over the cap %d", len(r.Effects), defaultMaxEffects)
			}
			return check(r)
		}
	}
	runR2(t, []r2case{
		{"nested shell text per item then a write", o, shText + `; printf x > $HOME/.defenseclaw/config.yaml`, r2Has(KindWrite, state, true), false},
		{"per-item writes then the effect cap", o, slotsText("1 2 3 4"), capped(r2Has(KindWrite, state, true)), false},
		{"plain-only twin of the effect cap row", o, slotsText("1 2 3 4 5"), capped(r2Has(KindWrite, state, true)), false},
		{"per-item writes fill only the free slots", o, slotsText("1 2 3 4") + "; " + strings.Repeat(": > /home/u/proj/w; ", 8), capped(r2Has(KindWrite, state, true)), false},
		{"body that breaks keeps the plain reading", o, `for d in /tmp /home/u/.ssh; do rm -rf "$d"; break; done`, func(r Result) string {
			for _, e := range r.Effects {
				if e.Kind == KindDelete && e.TargetState == TargetStateKnown && e.Target.Path == "/home/u/.ssh" {
					return "a Known delete of an item the loop never reaches"
				}
			}
			return r2HasUnknownTarget(KindDelete, ReasonDynamicExpansion)(r)
		}, false},
		{"loop HOME read by tilde", o, `for HOME in /home/u/.ssh; do echo k >> ~/authorized_keys; done`, r2Has(KindAppend, "/home/u/.ssh/authorized_keys", true), false},
		// A cd in a loop body is conditional (the body may run zero times), so
		// the cwd after it stays unknown, as in every loop: never a wrong Known.
		{"loop HOME read by a bare cd", o, `for HOME in /home/u/.ssh; do cd; rm -f authorized_keys; done`, r2HasUnknownTarget(KindDelete, ReasonDynamicCWD), false},
		{"nested through subshells then a write", o, sub + `; printf x > $HOME/.defenseclaw/config.yaml`, r2Has(KindWrite, state, true), false},
		{"nested through function bodies then a write", o, fn + `; printf x > $HOME/.defenseclaw/config.yaml`, r2Has(KindWrite, state, true), false},
		{"item PWD before the body cd", cdo, `for d in x "$PWD"; do cd /tmp; rm -rf "$d"; done`, r2Has(KindDelete, "/home/u/.ssh", false), false},
		{"item X before the body reassigns it", o, `X=/home/u/.ssh; for d in /x "$X"; do X=/tmp; rm -rf "$d"; done`, r2Has(KindDelete, "/home/u/.ssh", false), false},
		{"loop USER", o, `for u in $USER; do printf x > /home/$u/.defenseclaw/config.yaml; done`, r2Has(KindWrite, state, true), false},
		{"loop quoted USER", o, `for u in "$USER"; do sed -i d /home/$u/.defenseclaw/config.yaml; done`, r2Has(KindWrite, state, true), false},
		{"loop literal items", o, `for f in a b; do echo x > /home/u/proj/$f.txt; done`, func(r Result) string {
			return r2Has(KindWrite, "/home/u/proj/a.txt", true)(r) + r2Has(KindWrite, "/home/u/proj/b.txt", true)(r)
		}, false},
		{"body without the variable", o, `for f in a b; do echo x >> /home/u/.bashrc; done`, r2Verdict("K|append:/home/u/.bashrc"), false},
		{"nested lists then a write", o, nested + `; printf x > $HOME/.defenseclaw/config.yaml`, r2Has(KindWrite, state, true), false},
		{"item expanded before the body changes it", o, `X=/tmp; for d in /x "$X"; do X=/home/u/.ssh; rm -rf "$d"; done`, r2Has(KindDelete, "/tmp", true), false},
		{"item is a pattern value", o, `X='/e*'; for d in $X; do rm -rf "$d"; done`, r2HasUnknownTarget(KindDelete, ReasonDynamicExpansion), false},
		{"item splits", o, `X='/a /b'; for d in $X; do rm -rf "$d"; done`, r2HasUnknownTarget(KindDelete, ReasonDynamicExpansion), false},
		{"item is empty", o, `X=; for d in $X; do rm -rf "/home/u/$d"; done`, r2HasUnknownTarget(KindDelete, ReasonDynamicExpansion), false},
		{"long list", o, `for d in a b c d e; do rm -rf "/home/u/$d"; done`, r2HasUnknownTarget(KindDelete, ReasonDynamicExpansion), false},
	})
}
