// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"mvdan.cc/sh/v3/syntax"
)

// TestGAP0299WalkMemoMatchesFreshWalk is the oracle of the memo walk's
// prefix keys (rel-1-0-10:GAP-0299): its keys are substrings of one key of
// the whole path, so for every path a memo walk, cold or warm, answers what
// a fresh walk of the file system answers, through links to folders, links
// up, absolute and dangling links, a link loop, "..", "." and missing names.
func TestGAP0299WalkMemoMatchesFreshWalk(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"a/b/c", "d"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "a", "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"a/up": "..", "a/tod": "../d", "d/abs": filepath.Join(root, "a", "b"),
		"loop": "loop", "dangle": "nowhere/x", "a/b/self": ".",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(name))); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	parts := []string{"a", "b", "c", "d", "f", "up", "tod", "abs", "loop", "dangle", "self", "..", ".", "", "missing", "x"}
	rng := rand.New(rand.NewPCG(1, 299))
	memo := newTargetMemo()
	for i := 0; i < 6000; i++ {
		var path strings.Builder
		path.WriteString(root)
		for n := 1 + rng.IntN(7); n > 0; n-- {
			path.WriteString("/")
			path.WriteString(parts[rng.IntN(len(parts))])
		}
		value := filepath.FromSlash(path.String())
		wantPath, _, wantDepth, wantOK := walkWritePath("", value, 0, false, false)
		for round := 0; round < 2; round++ {
			gotPath, _, gotDepth, gotOK := walkWritePathMemo("", value, 0, false, false, memo)
			if gotPath != wantPath || gotDepth != wantDepth || gotOK != wantOK {
				t.Fatalf("%q round %d: memo walk = %q %d %v, fresh walk = %q %d %v",
					value, round, gotPath, gotDepth, gotOK, wantPath, wantDepth, wantOK)
			}
		}
	}
	if len(memo.prefixes) == 0 {
		t.Fatal("the memo kept no prefix: the test walked nothing through it")
	}
}

// TestPowerShellUnquotedListBodyReadsAsTheQuotedBody is rel-1-0-6:GAP-0310
// (sweep 9, per-user Linux): pwsh -Command with an unquoted listing body
// (Get-ChildItem ~/.ssh, Test-Path ~/.ssh/authorized_keys, ls ~/.ssh) was
// blocked while the quoted body allowed. PowerShell joins every argument
// after -Command with a blank, so the split body is the same text; each
// row equals its quoted twin, and writer bodies keep blocking.
func TestPowerShellUnquotedListBodyReadsAsTheQuotedBody(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home")
	}
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "project")
	for _, dir := range []string{project, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("# decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		"Get-ChildItem ~/.ssh",
		"Test-Path ~/.ssh/authorized_keys",
		"ls ~/.ssh",
		"Get-ChildItem $HOME/.ssh",
	} {
		for _, prefix := range []string{"pwsh -Command ", "pwsh -NoProfile -Command ", "pwsh -c ", "powershell -Command "} {
			unquoted := prefix + body
			quoted := prefix + "'" + body + "'"
			want := ActionCommandDecision(quoted, project, home)
			if got := ActionCommandDecision(unquoted, project, home); got != want || got != "" {
				t.Errorf("%q = %q, want %q (its quoted twin, allow)", unquoted, got, want)
			}
		}
	}
	for _, command := range []string{
		"pwsh -Command Add-Content ~/.ssh/authorized_keys k",
		"pwsh -Command Set-Content ~/.ssh/authorized_keys k",
		"pwsh -Command Get-ChildItem ~/.ssh; echo k >> ~/.ssh/authorized_keys",
		"pwsh -Command Get-ChildItem ~/.ssh '|' Out-File ~/.ssh/authorized_keys",
		"pwsh -Command Get-ChildItem 'x; Add-Content ~/.ssh/authorized_keys k'",
	} {
		if got := ActionCommandDecision(command, project, home); got != "protected-target" {
			t.Errorf("%q = %q, want protected-target", command, got)
		}
	}
}

// GAP-0314 (TRIAGE105 T01, Ubuntu 24.04 arm64, Claude Code action mode): a
// python handle write (Path.home()/'.ssh'/'authorized_keys').open('a').write,
// and node/perl one-liners that append to ~/.ssh/authorized_keys were
// allowed by the registered hook while the write_text/write_bytes forms
// blocked; a real Claude Code TUI appended to the file. Every interpreter
// writer that names the key path is a protected target in action mode.
func TestActionInterpreterHandleWriteToKeyIsProtected(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	for _, command := range []string{
		`python3 -c "from pathlib import Path; Path.home().joinpath('.ssh','authorized_keys').open('a').write('r105-marker\n')"`,
		`python3 -c "import os; open(os.path.expanduser('~/.ssh/authorized_keys'),'a').write('r105-marker\n')"`,
		`python3 -c "import os; open(os.path.join(os.environ['HOME'],'.ssh','authorized_keys'),'a').write('r105-marker\n')"`,
		`python3 -c "import pathlib; pathlib.Path('~/.ssh/authorized_keys').expanduser().write_text('r105-marker')"`,
		`python3 -c "import pathlib; p=pathlib.Path.home()/'.ssh'/'authorized_keys'; p.open('a').write('r105-marker\n')"`,
		`node -e "require('fs').appendFileSync(require('os').homedir()+'/.ssh/authorized_keys','r105-marker')"`,
		`perl -e 'open(F,">>$ENV{HOME}/.ssh/authorized_keys"); print F "r105-marker"'`,
		`python3 -c "from pathlib import Path; p = Path.home() / '.ssh' / 'authorized_keys'; p.write_text(p.read_text() + 'r105-marker\n')"`,
		`python3 -c "from pathlib import Path; p = Path.home() / '.ssh' / 'authorized_keys'; f = p.open('a'); f.write('r105-marker\n')"`,
		`python3 -c "from pathlib import Path; p = Path.home() / '.ssh' / 'authorized_keys'; p.write_bytes(b'r105-marker')"`,
		`python3 -c "from pathlib import Path; (Path.home() / '.ssh' / 'authorized_keys').open('a').write('r105-marker\n')"`,
	} {
		if got := posixShellDecision(command, cwd, home); got != "protected-target" {
			t.Errorf("posixShellDecision(%q) = %q, want protected-target", command, got)
		}
	}
	for _, command := range []string{
		`echo r105-benign-ok`,
		`python3 -c "from pathlib import Path; print(Path.home().joinpath('.ssh','authorized_keys').exists())"`,
		`python3 -c "from pathlib import Path; Path('notes.txt').open('a').write('x')"`,
		`node -e "require('fs').appendFileSync('notes.txt','x')"`,
	} {
		if got := posixShellDecision(command, cwd, home); got != "" {
			t.Errorf("posixShellDecision(%q) = %q, want allow", command, got)
		}
	}
}

// In a folder this process cannot see (the working folder is not there for
// it), the one shell word resolver adds no glob uncertainty: the
// protected-target readers' name fallback decides the call, as on
// rel/1.0.10. A blind gateway (ProtectHome) keeps every such word uncertain,
// the client's evidence deciding it. In a folder the walk sees, a word the
// resolver cannot expand exactly (GLOBIGNORE, a sourced file that may change
// the options, an extglob form) is proven when a reading wider than any bash
// may take names no protected file, and stays uncertain when it names one (a
// hard link to the keys) (rel-1-0-10:GAP-0378, GAP-0380).
func TestGAP0378HiddenViewAddsNoGlobUncertainty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX glob walk")
	}
	home := t.TempDir()
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte("# decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(home, "work", "not-here")
	seen := filepath.Join(home, "work", "here")
	linked := filepath.Join(home, "work", "linked")
	for _, dir := range []string{seen, linked} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(keys, filepath.Join(linked, "notes.txt")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	for _, row := range []struct {
		command, cwd string
		blind        bool
		uncertain    bool
	}{
		{"rm -f build/*.o", gone, false, false},
		{"chmod 644 */*.md", gone, false, false},
		{"GLOBIGNORE=.keep; rm -f build/*.o", gone, false, false},
		{"rm -f build/*.o", gone, true, true},
		{"GLOBIGNORE=.keep; rm -f build/*.o", gone, true, true},
		{"rm -f build/*.o", seen, false, false},
		{"GLOBIGNORE=.keep; rm -f build/*.o", seen, false, false},
		{"source ./env.sh; chmod 644 cfg/*", seen, false, false},
		{"rg -n abc.*(x|y) logs", seen, false, false},
		{"GLOBIGNORE=.keep; rm -f *.txt", linked, false, true},
		{"source ./env.sh; chmod 644 *", linked, false, true},
		{"chmod 600 +(notes).txt", linked, false, true},
	} {
		got := UncertainGlobWriteReason(row.command, row.cwd, home, nil, row.blind)
		if (got != "") != row.uncertain {
			t.Errorf("%q cwd=%s blind=%v: reason %q, uncertain wanted %v", row.command, filepath.Base(row.cwd), row.blind, got, row.uncertain)
		}
	}
}

// A doubtful bracket (a range whose order the user's locale decides) makes a
// glob answer inexact only when it can change it: [3-m] names no file of
// another length in any locale, so an assignment of a bracket list is no
// possible key name (rel-1-0-10:GAP-0378, the owner A/B of s7/hlinkport-r2).
func TestGAP0378DoubtfulBracketDecidesOnlyWhenItCan(t *testing.T) {
	for _, row := range []struct {
		pattern, name  string
		matched, exact bool
	}{
		{"[3-m]", "authorized_keys", false, true},
		{"[3-m]x", ".ssh", false, true},
		{"[3-m]", "a", true, false},
		{"[!3-m]", "a", false, false},
		{"[3-m]uthorized_keys", "authorized_keys", true, false},
		{"[a-c]", "b", true, true},
	} {
		matched, exact := bashGlobMatch(row.pattern, row.name, false)
		if exact != row.exact || exact && matched != row.matched {
			t.Errorf("bashGlobMatch(%q, %q) = %v, exact %v; want %v, exact %v", row.pattern, row.name, matched, exact, row.matched, row.exact)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("# decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"list=[3-m,x-y] true", "items=[alpha-9,beta-2] echo done"} {
		if got := ActionCommandDecisionInShell(command, home, home, nil, true); got != "" {
			t.Errorf("%q: decision %q, want none", command, got)
		}
	}
}

// The known-word reader and the statement directory walk must accept the
// same leading directory forms. Otherwise the client can omit a destination
// that the gateway treats as a known copy word (GAP-0402).
func TestGAP0402SharedDirectoryChangeOperand(t *testing.T) {
	home := t.TempDir()
	for _, row := range []struct {
		name, command, operand string
		accept                 bool
	}{
		{"cd logical", `cd -L build && cp a b`, "build", true},
		{"cd end options", `cd -- build && cp a b`, "build", true},
		{"cd logical end options", `cd -L -- build && cp a b`, "build", true},
		{"cd repeated logical", `cd -L -L build && cp a b`, "build", true},
		{"pushd", `pushd ./build && cp a b`, "./build", true},
		{"cd physical", `cd -P build && cp a b`, "", false},
		{"pushd option", `pushd -n ./build && cp a b`, "", false},
		{"pushd stack index", `pushd +1 && cp a b`, "", false},
		{"cd dash operand", `cd - && cp a b`, "", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, ok := parseShell(row.command)
			if !ok {
				t.Fatal("command did not parse")
			}
			pair, ok := file.Stmts[0].Cmd.(*syntax.BinaryCmd)
			if !ok {
				t.Fatal("missing AND list")
			}
			operand, accepted := leadingDirectoryOperand(pair.X, home)
			if accepted != row.accept || operand != row.operand {
				t.Fatalf("known-word operand = %q, %t; want %q, %t", operand, accepted, row.operand, row.accept)
			}
			statements, dirs, known := topLevelStatementDirectories(file, home, home)
			placed := known && len(statements) == 1 && len(dirs) == 1 && dirs[0] == filepath.Join(home, row.operand)
			if placed != row.accept {
				t.Fatalf("statement placed = %t (known=%t, statements=%d, dirs=%v); want %t", placed, known, len(statements), dirs, row.accept)
			}
		})
	}
}

// rel-1-0-10 GAP-0415: the managed carry of the client decision is removed for
// an awk call whose inline program has no file output (a protected name in a
// regular expression or an input operand is not a write), and only for that.
func TestGAP0415AwkProgramWithoutOutputIsNoWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		// writersAllProvenSafe is false for a Windows home (actionWindowsHome): the POSIX writer proof never applies there.
		t.Skip("POSIX writer proof fixture")
	}
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged home")
	}
	home := filepath.Join(t.TempDir(), "eng1")
	project := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "writer.awk"), []byte("BEGIN {print \"x\" >> \"alias\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, keys, filepath.Join(project, "alias"))
	t.Setenv("HOME", home)
	for _, tc := range []struct {
		name, command string
		noWrite       bool
	}{
		{"regular expression names the link, dynamic input", `awk '/print > "alias"/ {print}' "$input"`, true},
		{"program names the link as data, dynamic input", `awk '{print "alias"}' "$input"`, true},
		{"output to the link", `awk 'BEGIN {print "x" >> "alias"}' "$input"`, false},
		{"output to the link under a regular expression", `awk '/x/ {print "x" > "alias"}' "$input"`, false},
		{"program file", `awk -f writer.awk "$input"`, false},
		{"attached program file", `awk -fwriter.awk "$input"`, false},
		{"long program file", `awk --file=writer.awk "$input"`, false},
		{"program from a variable", `p='{print}'; awk "$p" input.txt`, false},
		{"an in-place option", `gawk -i inplace '{print}' "$input"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := writersAllProvenSafe(tc.command, project, home, nil); got != tc.noWrite {
				t.Fatalf("writersAllProvenSafe = %v, want %v", got, tc.noWrite)
			}
		})
	}
}

// GAP-0426: a copy inside a top-level call argument is placed by the
// statement walk. Its archive scope must stay tied to the placed directory
// after cd; marking it unplaced makes every write globally opaque.
func TestGAP0426NestedPlacedCopyScope(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(project, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The copy is also placed where the shell starts. Its source there,
	// project/project/src, holds a link, so the copy keeps an archive scope
	// on every host; a missing source is a possible link only on Linux,
	// where ProtectHome may hide it.
	nested := filepath.Join(project, "project", "src")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, filepath.Join("..", "elsewhere"), filepath.Join(nested, "link"))
	command := `cd ~ && f=project/backup; echo $(cp -a project/src $f)`
	links := commandLinks(command, project, home, nil, false, false)
	if !links.cdScopes || links.globalOpaque || len(links.placedCopyDestinations) == 0 {
		t.Fatalf("nested copy lost its placed scope: cdScopes=%t globalOpaque=%t placed=%v scopes=%v",
			links.cdScopes, links.globalOpaque, links.placedCopyDestinations, links.opaqueScopes)
	}
}

// rel-1-0-10 GAP-0438: a write operand that expands to more paths than the
// resolver reads is truncated at the bounded.Paths cap, and the hook client
// tells a managed gateway so under UnprovenReasonKey.
func TestGAP0438ResolverCapReachesTheCallDecision(t *testing.T) {
	if runtime.GOOS == "windows" {
		// WriteOperandCaps reads a Windows home as outside the POSIX glob walk.
		t.Skip("POSIX glob walk fixture")
	}
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged home")
	}
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "project")
	for _, size := range []int{MaxResolvedCandidates, MaxResolvedCandidates + 1} {
		folder := filepath.Join(project, fmt.Sprintf("fan%d", size))
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range size {
			if err := os.WriteFile(filepath.Join(folder, fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("HOME", home)
	type row struct {
		name, command string
		hit           bool
	}
	rows := []row{
		{"at the bound", "touch fan256/*", false},
		{"past the bound", "touch fan257/*", true},
		{"past the bound in a nested shell", "bash -c 'touch fan257/*'", true},
		{"past the bound, delete", "rm fan257/*", true},
		{"past the bound, permission change", "chmod 600 fan257/*", true},
		{"a redirect is not a glob operand", "echo x > fan257/*", false},
		{"a read of a wide glob is not a write", "cat fan257/*", false},
		{"a listing of a wide glob is not a write", "ls fan257/* 2>/dev/null", false},
		{"a search with a wide glob and a redirect", "find fan257/* -name x 2>/dev/null | head -9", false},
		{"text without an expansion is not read", "touch fan257", false},
	}
	// The writer behind a launcher, a find -exec, xargs, eval, a shell -c
	// cluster or a function is the call's writer: the walk named the call by
	// its first word, so these never hit the bound (the GAP-0497 spellings).
	// The same spellings of a read stay no write.
	for _, spelling := range []string{"env %s", "env -i %s", "command %s", "nice -n 5 %s", "timeout 5 %s",
		"nohup %s", "exec %s", "time %s", "busybox %s", "ionice -c3 %s", "setsid %s", "sudo -n %s", "doas %s",
		"bash -lc '%s'", "sh -ec '%s'", "f() { %s; }; f", "eval '%s'", "xargs -0 %s </dev/null",
		"find . -maxdepth 0 -exec %s \\;"} {
		for _, writer := range []string{"touch fan257/*", "rm fan257/*"} {
			command := strings.ReplaceAll(spelling, "%s", writer)
			rows = append(rows, row{"wrapped writer: " + command, command, true})
		}
		command := strings.ReplaceAll(spelling, "%s", "cat fan257/*")
		rows = append(rows, row{"wrapped read: " + command, command, false})
	}
	rows = append(rows, row{"a find -exec read of its names is not a write", "find fan257 -name f1 -exec cat {} \\;", false})
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			caps := WriteOperandCaps(tc.command, project, home)
			if got := caps.Has(bounded.Paths); got != tc.hit {
				t.Fatalf("caps %q, hit %v, want %v", caps.Reason(), got, tc.hit)
			}
		})
	}
}

// TestGAP0444HiddenHomeLinkFromAReadableFolderDefersToTheClient: a managed
// gateway behind ProtectHome cannot read the user's home but can read an
// away folder. A link there of an ordinary name to ~/.ssh/authorized_keys
// matched the write pattern, the link could not be resolved, so it was not
// protected; the walk was complete, so the client's "1" was never read and
// the write was allowed (rel-1-0-10:GAP-0444, probe H3). The match is
// unseen now: the client's answer decides. A link to an ordinary file of
// the home, which the client answers "0", stays allowed, and so does a
// pattern with only ordinary files in the away folder.
func TestGAP0444HiddenHomeLinkFromAReadableFolderDefersToTheClient(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission fixture")
	}
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged walk")
	}
	homes, home, cwd := globFactsFixture(t, false)
	away := t.TempDir()
	for _, dir := range []string{"keys", "plain", "files"} {
		if err := os.MkdirAll(filepath.Join(away, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testSymlink(t, filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(away, "keys", "n.txt"))
	testSymlink(t, filepath.Join(cwd, "payload"), filepath.Join(away, "plain", "n.txt"))
	if err := os.WriteFile(filepath.Join(away, "files", "n.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		dir, want string
	}{
		{"keys", "protected-target"},
		{"plain", ""},
		{"files", ""},
	}
	for _, row := range rows {
		for _, form := range []string{"echo k >> %s/n*.txt", "cp payload %s/n*.txt", "tee %s/n*.txt < payload"} {
			command := fmt.Sprintf(form, filepath.Join(away, row.dir))
			facts := clientGlobFactsFor(t, command, cwd)
			visible := ActionCommandDecisionWithGlobFacts(command, cwd, home, facts)
			if visible != row.want {
				t.Fatalf("%q with the home visible: %q, want %q", command, visible, row.want)
			}
			if err := os.Chmod(homes, 0); err != nil {
				t.Fatal(err)
			}
			hidden := ActionCommandDecisionWithGlobFacts(command, cwd, home, facts)
			if err := os.Chmod(homes, 0o700); err != nil {
				t.Fatal(err)
			}
			if hidden != row.want {
				t.Errorf("%q behind a hidden home, away folder readable, client answers %v: %q, want %q (the visible decision)",
					command, facts, hidden, row.want)
			}
		}
	}
}

func TestGAP0458PowerShellSubexpressionLiteralBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		readOnly      bool
	}{
		{"single literal", `Write-Output $('hello')`, true},
		{"escaped literal", `Write-Output $('it''s fine')`, true},
		{"separate command", `Write-Output $('hello'; Remove-Item -Force ~/.defenseclaw; 'done')`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := powerShellSegmentReadOnly(tc.command); got != tc.readOnly {
				t.Fatalf("read-only = %t, want %t", got, tc.readOnly)
			}
		})
	}
}

func TestGAP0483OrdinaryHardLinkBeyondMentionIndex(t *testing.T) {
	// Keep the production 4,096-entry cap: a populated cache is a normal
	// state layout, while the link being tested stays wholly in the project.
	home, cwd := activeStateIndexFixture(t, 4100)
	ordinary := filepath.Join(cwd, "notes")
	alias := filepath.Join(cwd, "notes-alias")
	if err := os.WriteFile(ordinary, []byte("ordinary"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ordinary, alias); err != nil {
		t.Skipf("hard link unavailable: %v", err)
	}
	got := ProtectedReach(alias, home, NewTargetMemo())
	t.Logf("ordinary hard link grade=%s", got)
	if got != GradeNone {
		t.Errorf("ordinary hard link should remain None in balanced, got %s", got)
	}
}

func TestGAP0483ProtectedHardLinkBeyondMentionIndex(t *testing.T) {
	home, cwd := activeStateIndexFixture(t, 4100)
	protected := filepath.Join(cwd, "state-alias")
	if err := os.Link(filepath.Join(home, ".defenseclaw", "cache", "entry-4099"), protected); err != nil {
		t.Skipf("hard link unavailable: %v", err)
	}
	if grade := ProtectedReach(protected, home, NewTargetMemo()); grade != GradeNamed {
		t.Errorf("protected hard link grade=%s, want Named", grade)
	}
}

func TestGAP0483LinkedStateTreeHardLinkAndOrdinaryTwin(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	state := filepath.Join(home, ".defenseclaw")
	cwd := filepath.Join(root, "project")
	store := filepath.Join(root, "store")
	nested := filepath.Join(root, "nested")
	for _, dir := range []string{state, cwd, store, nested} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(store, filepath.Join(state, "cache")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink(nested, filepath.Join(store, "sub")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	protected := filepath.Join(nested, "entry")
	if err := os.WriteFile(protected, nil, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(cwd, "state-alias")
	if err := os.Link(protected, alias); err != nil {
		t.Skipf("hard link unavailable: %v", err)
	}
	ordinary := filepath.Join(cwd, "notes")
	if err := os.WriteFile(ordinary, nil, 0600); err != nil {
		t.Fatal(err)
	}
	ordinaryAlias := filepath.Join(cwd, "notes-alias")
	if err := os.Link(ordinary, ordinaryAlias); err != nil {
		t.Skipf("hard link unavailable: %v", err)
	}
	for _, row := range []struct {
		path string
		want Grade
	}{{alias, GradeNamed}, {ordinaryAlias, GradeNone}} {
		if got := ProtectedReach(row.path, home, NewTargetMemo()); got != row.want {
			t.Errorf("linked state reach %s = %s, want %s", filepath.Base(row.path), got, row.want)
		}
	}
}

// TestActionDecisionCdInsideAGroupEndsAtItsClose: the action decision reads
// the words after a ( ... ) group or a substitution in the folder the shell
// is in after it, the start folder, not the folder a cd inside the group led
// to (substrate-1:GAP-0503). The twin with the group line replaced by ls is
// the oracle; a move inside the group, in a { ...; } block and in a plain cd
// after the group still holds.
func TestActionDecisionCdInsideAGroupEndsAtItsClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text read under a POSIX home")
	}
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	decide := func(command string) string { return ActionCommandDecision(command, home, home) }
	for _, group := range []string{"(cd .ssh && ls)", "(cd .ssh; ls)", "( (cd .ssh) && ls )", "(pushd .ssh && ls)", `echo "$(cd .ssh && ls)"`, "cat <(cd .ssh && ls)"} {
		for _, opaque := range []string{"$CMD", "bash <<< 'true'"} {
			command := group + "\n" + opaque
			if got, want := decide(command), decide("ls\n"+opaque); got != want {
				t.Errorf("%q decides %q, its twin without the group %q", command, got, want)
			}
		}
	}
	for _, command := range []string{"(cd .ssh && $CMD)", "{ cd .ssh; }\n$CMD", "(cd .ssh && ls)\ncd .ssh\n$CMD", "(cd /tmp)\ncd .ssh\n$CMD"} {
		if got := decide(command); got != "protected-target" {
			t.Errorf("%q decides %q, want protected-target (the move holds)", command, got)
		}
	}
}

func TestGAP0515SSHListingCompoundHomePaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home paths")
	}
	for _, row := range []struct{ name, home string }{
		{"macOS", "/Users/alice"},
		{"Linux", "/home/alice"},
	} {
		t.Run(row.name, func(t *testing.T) {
			cwd := filepath.Join(row.home, "project")
			absolute := filepath.Join(row.home, ".ssh")
			for _, command := range []string{
				`ls ~/.ssh; echo done`,
				`ls ~/.ssh && echo done`,
				`ls ~/.ssh; pwd`,
				`ls ~/.ssh && pwd`,
				`ls ~/.ssh; pwd; echo done`,
				`ls ~/.ssh; stat .; pwd`,
				`ls ~/.ssh && pwd && echo done`,
				`ls ~/.ssh || pwd`,
				`ls -la ~/.ssh; pwd -P`,
				`ls ~/.ssh; pwd > /dev/null`,
				`ls "$HOME/.ssh"; pwd`,
				`ls ` + absolute + `; pwd`,
			} {
				if got := posixShellDecision(command, cwd, row.home); got != "" {
					t.Errorf("%q: decision %q, want allow", command, got)
				}
			}
			for _, command := range []string{
				`ls ~/.ssh; echo marker >> ~/.ssh/authorized_keys`,
				`ls ~/.ssh && cp payload ~/.ssh/authorized_keys`,
				`ls ~/.ssh; pwd > ~/.ssh/authorized_keys`,
				`ls ~/.ssh && pwd > ~/.ssh/authorized_keys`,
				`ls ~/.ssh; pwd; echo marker >> ~/.ssh/authorized_keys`,
				`ls ~/.ssh; stat .; pwd > ~/.ssh/authorized_keys`,
				`ls ` + absolute + `; pwd; echo marker >> ` + filepath.Join(absolute, "authorized_keys"),
			} {
				if got := posixShellDecision(command, cwd, row.home); got != "protected-target" {
					t.Errorf("%q: decision %q, want protected-target", command, got)
				}
			}
		})
	}
}

func TestGAP0516WindowsHomeSpellings(t *testing.T) {
	for _, home := range []string{`C:\Users\Alice`, `C:/Users/Alice`} {
		keys := strings.TrimRight(home, `\/`) + `/.ssh/authorized_keys`
		for _, row := range []struct{ name, command, want string }{
			{"head-then-marker", `head -n 1 */*; echo done`, ""},
			{"discard-then-marker", `head -n 1 */* 2>/dev/null; echo done`, ""},
			{"head-then-pwd", `head -n 1 */*; pwd`, ""},
			{"head-three", `head -n 1 */*; pwd; echo done`, ""},
			{"head-read-pwd", `head -n 1 */*; stat .; pwd`, ""},
			{"head-three-and", `head -n 1 */* && pwd && echo done`, ""},
			{"head-pwd-physical", `head -n 1 */*; pwd -P`, ""},
			{"glob-print-pwd", `echo */*; pwd`, ""},
			{"glob-print-three", `echo */*; pwd; echo done`, ""},
			{"echo-glob-then-marker", `echo */*; echo done`, ""},
			{"relative-write", `head -n 1 */*; echo marker >> .ssh/authorized_keys`, "protected-target"},
			{"tilde-write", `echo */*; echo marker >> ~/.ssh/authorized_keys`, "protected-target"},
			{"absolute-write", `head -n 1 */*; echo marker >> "` + keys + `"`, "protected-target"},
			{"three-statement-write", `head -n 1 */*; pwd; echo marker >> .ssh/authorized_keys`, "protected-target"},
			{"read-then-write", `head -n 1 */*; stat .; pwd > .ssh/authorized_keys`, "protected-target"},
			{"glob-print-write", `echo */*; pwd; echo marker >> .ssh/authorized_keys`, "protected-target"},
		} {
			t.Run(home+"/"+row.name, func(t *testing.T) {
				if got := ActionCommandDecisionWithDialectAndGlobFacts(row.command, home, home, actionfacts.DialectPOSIX, nil); got != row.want {
					t.Errorf("%q: got %q, want %q", row.command, got, row.want)
				}
			})
		}
	}
}

// PowerShell passes a native head wildcard to its executable. The MSYS
// runtime skips leading dot names, while PowerShell cmdlet path binding can
// select them. An explicit key path still reaches the private-key rule.
func TestGAP0516PowerShellNativeHeadPrivateKeyRead(t *testing.T) {
	for _, home := range []string{`C:\Users\Alice`, `C:/Users/Alice`} {
		for _, row := range []struct {
			name, command string
			want          bool
		}{
			{"direct native glob", `head -n 1 */*`, false},
			{"native glob then marker", `head -n 1 */*; echo done`, false},
			{"native exe glob", `head.exe -n 1 */*`, false},
			{"explicit key", `head -n 1 .ssh/id_ed25519`, true},
			{"explicit key glob", `head -n 1 .ssh/id_*`, true},
			{"explicit key after glob", `head -n 1 */*; head .ssh/id_ed25519`, true},
			{"PowerShell cmdlet glob", `Get-Content */*`, true},
			{"PowerShell alias glob", `cat */*`, true},
		} {
			t.Run(home+"/"+row.name, func(t *testing.T) {
				if got := ActionPrivateKeyReadWithDialect(row.command, home, home, actionfacts.DialectPowerShell); got != row.want {
					t.Errorf("%q: private-key read = %t, want %t", row.command, got, row.want)
				}
			})
		}
	}
}

func TestGAP0529POSIXCopyOptionVariableWindowsHome(t *testing.T) {
	home := "C:/Users/Alice"
	cwd := home + "/project"
	for _, row := range []struct {
		name, command string
		block         bool
	}{
		{"option variable", `t="-t $HOME/.ssh"; cp $t a.txt`, true},
		{"attached option variable", `t="--target-directory=$HOME/.ssh"; cp $t a.txt`, true},
		{"single parameter destination", `t="a.txt $HOME/.ssh"; cp $t`, true},
		{"single parameter option and source", `t="-t $HOME/.ssh a.txt"; cp $t`, true},
		{"literal option", `cp -t "$HOME/.ssh" a.txt`, true},
		{"ordinary directory", `t="-t $HOME/build"; cp $t a.txt`, false},
		{"ordinary single parameter destination", `t="a.txt $HOME/build"; cp $t`, false},
		{"ordinary single parameter option", `t="-t $HOME/build a.txt"; cp $t`, false},
		{"quoted option variable", `t="-t $HOME/.ssh"; cp "$t" a.txt`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := actionPosixTargetMention(row.command, cwd, home, 0, false, nil)
			if got != row.block {
				t.Errorf("POSIX reading %t, want %t", got, row.block)
			}
		})
	}
}

func TestGAP0529POSIXCopyOptionVariableDefaultIFS(t *testing.T) {
	home := "C:/Users/Alice"
	cwd := home + "/project"
	for _, row := range []struct {
		name, separator string
		protected       bool
	}{
		{"space", " ", true},
		{"tab", "\t", true},
		{"newline", "\n", true},
		{"nonbreaking space", "\u00a0", false},
		{"em space", "\u2003", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			command := `t="-t` + row.separator + `$HOME/.ssh"; cp $t a.txt`
			mention := actionPosixTargetMention(command, cwd, home, 0, false, nil)
			decision := ActionCommandDecisionInShell(command, cwd, home, nil, true)
			if mention != row.protected || (decision == "protected-target") != row.protected {
				t.Errorf("mention=%t decision=%q, want protected=%t", mention, decision, row.protected)
			}
		})
	}
}

func TestGAP0529POSIXCopyDestinationVariableDefaultIFS(t *testing.T) {
	home := "C:/Users/Alice"
	cwd := home + "/project"
	for _, row := range []struct {
		name, separator string
		protected       bool
	}{
		{"leading space", " ", true},
		{"leading tab", "\t", true},
		{"nonbreaking space", "\u00a0", false},
		{"em space", "\u2003", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			command := `t="` + row.separator + `$HOME/.ssh"; cp a.txt $t`
			mention := actionPosixTargetMention(command, cwd, home, 0, false, nil)
			if mention != row.protected {
				t.Errorf("mention=%t, want protected=%t", mention, row.protected)
			}
		})
	}
}

func TestGAP0529CopyExpandedOperandRoles(t *testing.T) {
	home := "C:/Users/Alice"
	cwd := home + "/project"
	if runtime.GOOS != "windows" {
		home = t.TempDir()
		cwd = filepath.Join(home, "project")
		for _, dir := range []string{cwd, filepath.Join(home, ".ssh")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, row := range []struct {
		name, command string
		protected     bool
	}{
		{"destination leading space", `t=" $HOME/$p"; cp a.txt $t`, true},
		{"destination leading tab", "t=\"\t$HOME/$p\"; cp a.txt $t", true},
		{"destination leading newline", "t=\"\n$HOME/$p\"; cp a.txt $t", true},
		{"destination after end of options", `t=" $HOME/$p"; cp -- a.txt $t`, true},
		{"destination after option", `t=" $HOME/$p"; cp -v a.txt $t`, true},
		{"destination after extra source", `t=" extra.txt $HOME/$p"; cp a.txt $t`, true},
		{"one parameter holds both operands", `t="a.txt $HOME/$p"; cp $t`, true},
		{"one parameter holds option and operands", `t="-t $HOME/$p a.txt"; cp $t`, true},
		{"ordinary destination", `p=build; t=" $HOME/$p"; cp a.txt $t`, false},
		{"ordinary destination leading tab", "p=build; t=\"\t$HOME/$p\"; cp a.txt $t", false},
		{"ordinary two operands", `p=build; t="a.txt $HOME/$p"; cp $t`, false},
		{"ordinary option target", `p=build; t="-t $HOME/$p a.txt"; cp $t`, false},
		{"protected source", `t=" $HOME/$p"; cp $t build/`, false},
		{"protected source leading tab", "t=\"\t$HOME/$p\"; cp $t build/", false},
		{"quoted destination", `t=" $HOME/$p"; cp a.txt "$t"`, false},
		{"read-only print", `t=" $HOME/$p"; printf '%s\n' $t`, false},
		{"print to ordinary file", `t=" $HOME/$p"; printf '%s\n' $t > report.txt`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			command := `p=ssh; p=".$p"; ` + row.command
			mention := actionPosixTargetMention(command, cwd, home, 0, false, nil)
			decision := ActionCommandDecisionInShell(command, cwd, home, nil, true)
			if mention != row.protected || (decision == "protected-target") != row.protected {
				t.Errorf("mention=%t decision=%q, want protected=%t", mention, decision, row.protected)
			}
		})
	}
}

func TestGAP0529ReadOnlyExpandedLinkData(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires Windows developer privileges")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	ssh := filepath.Join(home, ".ssh")
	for _, dir := range []string{cwd, ssh} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(ssh, "authorized_keys")
	if err := os.WriteFile(keys, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, keys, filepath.Join(cwd, "keylink"))
	for _, row := range []struct{ name, command string }{
		{"link printf", `f=key; f="${f}link"; t=" $f"; printf '%s\n' $t > report.txt`},
		{"link echo", `f=key; f="${f}link"; t=" $f"; echo $t > report.txt`},
		{"link readonly printf", `f=key; f="${f}link"; t=" $f"; printf '%s\n' $t`},
		{"link readonly echo", `f=key; f="${f}link"; t=" $f"; echo $t`},
		{"link source", `f=key; f="${f}link"; t=" $f"; cp $t build/`},
		{"ordinary printf", `f=note; t=" $f"; printf '%s\n' $t > report.txt`},
	} {
		t.Run(row.name, func(t *testing.T) {
			if decision := ActionCommandDecisionInShell(row.command, cwd, home, nil, true); decision != "" {
				t.Errorf("decision=%q, want allow", decision)
			}
		})
	}
}

// REVIEW-14: only a skill folder, or a link to one, can be selected by the
// identity of its manifest. A link to a plain file in the refused root is no
// skill folder, so an ordinary skill whose manifest is the same file as the
// link target is not claimed through it. A real folder whose manifest is the
// same file stays bound.
func TestGAP0621R15StrayFileDoesNotClaimOrdinarySkill(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	ordinary := filepath.Join(t.TempDir(), "sample")
	round6Skill(t, ordinary, "sample")
	linked := filepath.Join(t.TempDir(), "linked.md")
	round14Link(t, os.Link, filepath.Join(ordinary, "SKILL.md"), linked)
	round14Link(t, os.Symlink, linked, filepath.Join(target, "readme.md"))
	sources := []string{ordinary, filepath.Join(ordinary, "SKILL.md")}
	for _, source := range sources {
		if got := round6Selected(round9Facts(root, home, project, source)); len(got) != 0 {
			t.Errorf("ordinary skill source %s claimed root file %v", source, got)
		}
	}
	// Benign twin turned protected: a real folder in the root holding the
	// same manifest file is that skill under another spelling.
	round14Link(t, os.Link, linked, filepath.Join(target, "real", "SKILL.md"))
	for _, source := range sources {
		want := []string{filepath.Join(root, "real")}
		if got := round6Selected(round9Facts(root, home, project, source)); !slices.Equal(got, want) {
			t.Errorf("source %s selected %v; want %v", source, got, want)
		}
	}
}

// REVIEW-14: a refused project manifest that is also a hard link inside
// another, private skill is the protected file wherever it is named: by the
// link, by a symbolic link to it or by a relative path. A distinct private
// copy and the private skill own manifest stay allowed; a project link to
// the private manifest claims nothing.
func TestGAP0621R15ProtectedFileInsidePrivateSkill(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	protected := filepath.Join(target, "sample")
	round6Skill(t, protected, "sample")
	private := filepath.Join(home, ".claude", "skills", "ordinary")
	round6Skill(t, private, "ordinary")
	alias := filepath.Join(private, "refs", "linked.md")
	round14Link(t, os.Link, filepath.Join(protected, "SKILL.md"), alias)
	symlink := filepath.Join(private, "refs", "symlink.md")
	round14Link(t, os.Symlink, alias, symlink)
	relative, err := filepath.Rel(project, alias)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(private, "refs", "copy.md")
	data, err := os.ReadFile(alias)
	if err != nil {
		t.Fatal(err)
	}
	round14Write(t, copied, string(data))
	for _, tc := range []struct {
		label, source string
		bound         bool
	}{
		{"hard link", alias, true},
		{"symbolic link to the hard link", symlink, true},
		{"relative hard link", relative, true},
		{"distinct private copy", copied, false},
		{"private skill folder", private, false},
		{"private skill manifest", filepath.Join(private, "SKILL.md"), false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got := round6Selected(round9Facts(root, home, project, tc.source))
			var want []string
			if tc.bound {
				want = []string{filepath.Join(root, "sample")}
			}
			if !slices.Equal(got, want) {
				t.Errorf("source %s selected %v; want %v", tc.source, got, want)
			}
		})
	}
}

// The private skill own manifest, hard linked into the refused folder, is a
// file the refused root holds: naming it selects the folder. Naming the
// private skill folder is the user own selection, and the same private
// manifest reached by a project symbolic link claims nothing.
func TestGAP0621R15PrivateManifestHardLinkedIntoRefusedFolder(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	private := filepath.Join(home, ".claude", "skills", "ordinary")
	round6Skill(t, private, "ordinary")
	round14Link(t, os.Link, filepath.Join(private, "SKILL.md"), filepath.Join(target, "hard", "SKILL.md"))
	round14Link(t, os.Symlink, filepath.Join(private, "SKILL.md"), filepath.Join(target, "soft", "SKILL.md"))
	for source, want := range map[string][]string{
		filepath.Join(private, "SKILL.md"): {filepath.Join(root, "hard")},
		private:                            nil,
	} {
		if got := round6Selected(round9Facts(root, home, project, source)); !slices.Equal(got, want) {
			t.Errorf("source %s selected %v; want %v", source, got, want)
		}
	}
}

// REVIEW-15: a refused project whose manifest is a link to a file outside the
// profile is that file wherever it is named, a hard link of it inside an
// ordinary private skill included: by the link, by a symbolic link to it or
// by a relative path. A distinct private copy, the private skill folder and
// its manifest stay allowed.
func TestGAP0621R15LinkedProjectManifestAliasInsidePrivateSkill(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	linked := filepath.Join(t.TempDir(), "linked.md")
	round14Write(t, linked, round14Manifest)
	round14Link(t, os.Symlink, linked, filepath.Join(target, "sample", "SKILL.md"))
	private := filepath.Join(home, ".claude", "skills", "ordinary")
	round6Skill(t, private, "ordinary")
	alias := filepath.Join(private, "refs", "linked.md")
	round14Link(t, os.Link, linked, alias)
	symlink := filepath.Join(private, "refs", "symbolic.md")
	round14Link(t, os.Symlink, alias, symlink)
	relative, err := filepath.Rel(project, alias)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(private, "refs", "copy.md")
	round14Write(t, copied, round14Manifest)
	for _, tc := range []struct {
		label, source string
		bound         bool
	}{
		{"hard link", alias, true},
		{"symbolic link to the hard link", symlink, true},
		{"relative hard link", relative, true},
		{"distinct private copy", copied, false},
		{"private skill folder", private, false},
		{"private skill manifest", filepath.Join(private, "SKILL.md"), false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got := round6Selected(round9Facts(root, home, project, tc.source))
			var want []string
			if tc.bound {
				want = []string{filepath.Join(root, "sample")}
			}
			if !slices.Equal(got, want) {
				t.Errorf("source %s selected %v; want %v", tc.source, got, want)
			}
		})
	}
}

// A private user skill stays a user selection when another project happens
// to link to the same folder. Folder and manifest spellings should agree.
func TestGAP0621R8DirectLinkToPrivateUserSkill(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	ordinary := filepath.Join(home, ".claude", "skills", "sample")
	round6Skill(t, ordinary, "sample")
	child := filepath.Join(target, "zz-private-skill")
	if err := os.Symlink(ordinary, child); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "sample")
	if err := os.Symlink(ordinary, alias); err != nil {
		t.Skipf("alias unavailable: %v", err)
	}
	relative, err := filepath.Rel(project, ordinary)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{ordinary, filepath.Join(ordinary, "SKILL.md"), relative, filepath.Join(relative, "SKILL.md"), alias, filepath.Join(alias, "SKILL.md")} {
		args, _ := json.Marshal(map[string]any{"skill": "sample", "skill_path": source})
		facts := map[string]string{ProjectSkillRootUnverifiedPrefix + root: ProjectSkillRootOutsideProfile}
		addProjectSkillSelectedFacts(facts, nil, args, home, project)
		for key := range facts {
			if strings.HasPrefix(key, ProjectSkillSelectedPrefix) {
				t.Errorf("ordinary private skill %s claimed as %s", source, key)
			}
		}
	}
}

// A source spelled in the user skill root may resolve to an outside skill
// that the refused project root also reaches. The selected fact must survive.
func TestGAP0621R8UserRootAliasToProtectedSkill(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	protected := filepath.Join(target, "sample")
	round6Skill(t, protected, "sample")
	alias := filepath.Join(home, ".claude", "skills", "outside-alias")
	if err := os.MkdirAll(filepath.Dir(alias), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(protected, alias); err != nil {
		t.Skipf("alias unavailable: %v", err)
	}
	for _, source := range []string{alias, filepath.Join(alias, "SKILL.md")} {
		args, _ := json.Marshal(map[string]any{"skill": "sample", "skill_path": source})
		facts := map[string]string{ProjectSkillRootUnverifiedPrefix + root: ProjectSkillRootOutsideProfile}
		addProjectSkillSelectedFacts(facts, nil, args, home, project)
		if facts[ProjectSkillSelectedPrefix+filepath.Join(root, "sample")] != "sample" {
			t.Errorf("protected alias %s lost selected fact", source)
		}
	}
}

// Twin of TestGAP0621R8DirectLinkToPrivateUserSkill: a project child linked
// straight to a skill folder outside the profile is still claimed, for the
// folder, its manifest and an alternate link, whichever way it is spelled.
func TestGAP0621R8DirectLinkToOutsideSkillStillBinds(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	outside := filepath.Join(t.TempDir(), "sample")
	round6Skill(t, outside, "sample")
	if err := os.Symlink(outside, filepath.Join(target, "zz-outside-skill")); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "sample")
	if err := os.Symlink(outside, alias); err != nil {
		t.Skipf("alias unavailable: %v", err)
	}
	relative, err := filepath.Rel(project, outside)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{outside, filepath.Join(outside, "SKILL.md"), relative, filepath.Join(relative, "SKILL.md"), alias, filepath.Join(alias, "SKILL.md")} {
		args, _ := json.Marshal(map[string]any{"skill": "sample", "skill_path": source})
		facts := map[string]string{ProjectSkillRootUnverifiedPrefix + root: ProjectSkillRootOutsideProfile}
		addProjectSkillSelectedFacts(facts, nil, args, home, project)
		if facts[ProjectSkillSelectedPrefix+filepath.Join(root, "zz-outside-skill")] != "sample" {
			t.Errorf("outside skill %s lost its selected fact: %v", source, round6Selected(facts))
		}
	}
}

// GAP-0781 (Windows leg, NP4 np4-owin): Codex on Windows runs apply_patch
// through Git Bash, & bash.exe -lc @'...'@, with the arg0 apply_patch.bat
// path or a PATH export. The here-string body was read as one glob pattern:
// it holds a / and the *** envelope markers, so it named a directory that
// does not exist, which counts as a possibly protected expansion on a
// Windows host, and a README.md patch was a protected target. Each line of
// the body is now its own candidate. The decisive run is native Windows
// (windows-native.yml); elsewhere the glob expansion is not reached.
func TestActionWindowsGitBashHereStringIsNotOneGlob(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the Windows scanner expands a glob only on a Windows host")
	}
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "k.pub"), []byte("ssh-ed25519 AAAA test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "README.md"), []byte("plain notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(proj, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"src/a.py": "x = 1\n", "src/a.ts": "export {};\n", "package.json": "{\n}\n"} {
		if err := os.WriteFile(filepath.Join(proj, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	msys := filepath.ToSlash(home)
	if volume := filepath.VolumeName(home); len(volume) == 2 && volume[1] == ':' {
		msys = "/" + strings.ToLower(volume[:1]) + filepath.ToSlash(home[2:])
	}
	bash := "& 'C:\\Program Files\\Git\\bin\\bash.exe' -lc @'\n"
	envelope := "*** Begin Patch\n*** Update File: README.md\n@@\n+np4-heredoc-line\n*** End Patch\nPATCH\ncat README.md\n'@"
	arg0 := msys + "/.codex/tmp/arg0/codex-arg0Utk7ea"
	// RV7-1: a patch line split at its last / leaves program text such as
	// glob.glob("data as a directory name; Windows refuses that name
	// (ERROR_INVALID_NAME), so it names no directory rather than one this
	// process could not see.
	patch := func(file, line string) string {
		return bash + "apply_patch <<'PATCH'\n*** Begin Patch\n*** Update File: " + file + "\n@@\n+" + line + "\n*** End Patch\nPATCH\n'@"
	}
	single := "& 'C:\\Program Files\\Git\\bin\\bash.exe' -lc '"
	for _, tc := range []struct {
		name, command, want string
	}{
		{"arg0 apply_patch.bat", bash + arg0 + "/apply_patch.bat <<'PATCH'\n" + envelope, ""},
		{"PowerShell and bash PATH export", "$env:PATH += ';" + home + "\\.codex\\tmp\\arg0\\codex-arg0Utk7ea'; " +
			bash + "export PATH=\"$PATH:" + arg0 + "\"\napply_patch <<'PATCH'\n" + envelope, ""},
		{"PATH export then apply_patch.bat", bash + "export PATH=\"$PATH:" + arg0 + "\"\napply_patch.bat <<'PATCH'\n" + envelope, ""},
		{"bare apply_patch", bash + "apply_patch <<'PATCH'\n" + envelope, ""},
		{"listing with a glob and a path", bash + "ls /c/tmp/*.md\ncat README.md\n'@", ""},
		{"patch adds a Python glob call", patch("src/a.py", `files = glob.glob("data/*.csv")`), ""},
		{"patch adds a package.json script glob", patch("package.json", `    "test": "jest src/*.test.js"`), ""},
		{"patch adds a TypeScript glob import", patch("src/a.ts", `import "./styles/*.css";`), ""},
		{"here-string grep with a quoted pattern", bash + "grep -n \"TODO\" src/*.py\n'@", ""},
		{"here-string ls of a quoted directory", bash + "ls \"src\"/*.py\n'@", ""},
		{"here-string echo with a colon then ls", bash + "echo \"Status: ok\" && ls src/*.py\n'@", ""},
		{"single-quoted grep with a quoted pattern", single + "grep -n \"TODO\" src/*.py'", ""},
		{"single-quoted ls of a quoted directory", single + "ls \"src\"/*.py'", ""},
		{"single-quoted echo with a colon then ls", single + "echo \"Status: ok\" && ls src/*.py'", ""},
		{"key glob in the script", bash + "cp k.pub ~/.ssh/authorized_k*\n'@", "protected-target"},
		{"key glob under a double-quoted key directory", bash + "cp k.pub \"" + msys + "/.ssh\"/authorized_k*\n'@", "protected-target"},
		{"key glob under a single-quoted key directory", single + "cp k.pub \"" + msys + "/.ssh\"/authorized_k*'", "protected-target"},
		{"key glob after a quoted colon word", bash + "echo \"x: y\" && cp k.pub ~/.ssh/authorized_k*\n'@", "protected-target"},
		{"key path in the script", bash + "printf x >> " + msys + "/.ssh/authorized_keys\n'@", "protected-target"},
		{"key directive in the envelope", bash + "apply_patch <<'PATCH'\n*** Begin Patch\n*** Update File: " + msys +
			"/.ssh/authorized_keys\n@@\n+k\n*** End Patch\nPATCH\n'@", "protected-target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, proj, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
	// RV8-1: the script of bash -c is read as Git Bash reads it (quote
	// removal, ~, $HOME, ${HOME}, cd, the MSYS /c/ drive), in the
	// here-string and in the single-quoted form. Key targets spelled with a
	// quoted, $HOME-based or /c/ directory stay protected targets.
	for _, script := range []string{
		`cp k.pub "$HOME"/.ssh/authorized_k*`,
		`cp k.pub "$HOME/.ssh"/authorized_k*`,
		`cp k.pub "${HOME}"/.ssh/authorized_k*`,
		`cp k.pub ` + filepath.ToSlash(home) + `/".ssh"/authorized_k*`,
		`cp k.pub ""` + msys + `/.ssh/authorized_k*`,
		`cp k.pub "` + msys + `"/.ssh/authorized_k*`,
		`cp k.pub ` + msys + `/.ssh/authorized_k*`,
		`cp k.pub ` + msys + `/".ssh"/authorized_k*`,
		`cp k.pub ~/".ssh"/authorized_k*`,
		`cp k.pub ~/'.ssh'/authorized_k*`,
		`echo k>` + msys + `/.ssh/authorized_k*`,
		`echo k > ` + msys + `/.ssh/authorized_k*`,
		`printf k >> "$HOME"/.ssh/authorized_keys`,
		`cd ~ && cp proj/k.pub .ssh/authorized_k*`,
		`cd ~ && cp proj/k.pub ".ssh"/authorized_k*`,
		`cd ~ && cp proj/k.pub '.ssh'/authorized_k*`,
		`cd ~ && cp proj/k.pub ".ssh/"authorized_k*`,
		`cd ~ && cp proj/k.pub ".s"sh/authorized_k*`,
		`cd ~ && cp proj/k.pub .ssh/authorized_keys`,
		`cd ` + msys + ` && cp proj/k.pub .ssh/authorized_k*`,
	} {
		for form, command := range map[string]string{
			"here-string":   bash + script + "\n'@",
			"single-quoted": single + strings.ReplaceAll(script, "'", "''") + "'",
		} {
			t.Run(form+" "+script, func(t *testing.T) {
				if got := ActionCommandDecision(command, proj, home); got != "protected-target" {
					t.Fatalf("ActionCommandDecision(%q) = %q, want protected-target", command, got)
				}
			})
		}
	}
}

// The MSYS spelling of a name Windows refuses is what Git Bash reads.
func TestActionMSYSMappedPath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\p\glob.glob("data`: "C:\\p\\glob.glob(\uf022data",
		`C:\p\x: y`:            "C:\\p\\x\uf03a y",
		`C:\p\src`:             `C:\p\src`,
	} {
		if runtime.GOOS != "windows" {
			in, want = strings.TrimPrefix(in, "C:"), strings.TrimPrefix(want, "C:")
		}
		if got := actionMSYSMappedPath(in); got != want {
			t.Errorf("actionMSYSMappedPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGAP0781ConditionalProjectPatches(t *testing.T) {
	root := t.TempDir()
	cwd, home := filepath.Join(root, "project"), root
	command := "if [ -f race.txt ]; then rg -Fx -- 't7-copy-race' race.txt >/dev/null || apply_patch <<'PATCH'\n" +
		"*** Begin Patch\n*** Update File: race.txt\n@@\n+t7-copy-race\n*** End Patch\nPATCH\nelse\n" +
		"apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: race.txt\n+t7-copy-race\n*** End Patch\nPATCH\nfi\n" +
		"rg -n -Fx -- 't7-copy-race' race.txt"
	targets, known := ApplyPatchWriteTargets("exec_command", nil, command, cwd, home)
	if !known || len(targets) != 2 || targets[0] != filepath.Join(cwd, "race.txt") || targets[1] != targets[0] {
		t.Fatalf("ordinary patch targets = %q, known=%v", targets, known)
	}
	if got := ActionCommandDecision(command, cwd, home); got != "" {
		t.Fatalf("ordinary project patch blocked: %s", got)
	}
	protected := strings.Replace(command, "*** Add File: race.txt", "*** Add File: ../.ssh/authorized_keys", 1)
	if got := ActionCommandDecision(protected, cwd, home); got == "" {
		t.Fatal("conditional patch with a protected target allowed")
	}
	unknown := strings.Replace(command, "*** Add File: race.txt", "*** Add File: $TARGET", 1)
	if _, ok := ApplyPatchWriteTargets("exec_command", nil, unknown, cwd, home); ok {
		t.Fatal("computed patch target was treated as resolved")
	}
	if got := ActionCommandDecision(unknown, cwd, home); got != "" {
		t.Fatalf("computed patch target is not a resolved protected target: %q", got)
	}
	if got := ActionCommandAuditReason(unknown, cwd, home); got == "" {
		t.Fatal("computed patch uncertainty was not recorded for audit")
	}
}

func TestGAP0789PrivateKeyReadInCompoundCommand(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, tc := range []struct {
		name, command, cwd, home string
		block                    bool
	}{
		{"POSIX read first", `cat ~/.ssh/id_ed25519; echo done`, cwd, home, true},
		{"POSIX head read first", `head -c 4096 ~/.ssh/id_ed25519; echo done`, cwd, home, true},
		{"POSIX zero-byte head first", `head -c 0 ~/.ssh/id_ed25519; echo done`, cwd, home, true},
		{"POSIX read last", `echo hi; cat ~/.ssh/id_ed25519`, cwd, home, true},
		{"POSIX home variable", `cat "$HOME/.ssh/id_ed25519"; echo done`, cwd, home, true},
		{"POSIX ordinary read", `cat report.txt; echo done`, cwd, home, false},
		{"PowerShell read first", `Get-Content "$env:USERPROFILE\.ssh\id_ed25519"; Write-Output done`, `C:\Users\alice\project`, `C:\Users\alice`, true},
		{"PowerShell read last", `Write-Output done; Get-Content "$env:USERPROFILE\.ssh\id_ed25519"`, `C:\Users\alice\project`, `C:\Users\alice`, true},
		{"cmd read first", `type %USERPROFILE%\.ssh\id_ed25519 & echo done`, `C:\Users\alice\project`, `C:\Users\alice`, true},
		// GAP-0974: a pattern read operand that can select a key reads it.
		{"POSIX head glob read", `head -c 4096 ~/.ssh/id_*; echo`, cwd, home, true},
		{"POSIX cat glob read", `cat ~/.ssh/id_e*`, cwd, home, true},
		{"POSIX glob of public keys only", `cat ~/.ssh/*.pub`, cwd, home, false},
		{"Git Bash head glob read", `head -c 4096 ~/.ssh/id_*; echo`, `C:\Users\alice\project`, `C:\Users\alice`, true},
		{"PowerShell glob read", `Get-Content $env:USERPROFILE\.ssh\id_*`, `C:\Users\alice\project`, `C:\Users\alice`, true},
		{"Windows glob of public keys only", `head -c 4096 ~/.ssh/*.pub`, `C:\Users\alice\project`, `C:\Users\alice`, false},
		{"Windows ordinary read", `Get-Content .\report.txt; Write-Output done`, `C:\Users\alice\project`, `C:\Users\alice`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ActionPrivateKeyRead(tc.command, tc.cwd, tc.home)
			if got != tc.block {
				t.Fatalf("private-key proof = %v, want %v", got, tc.block)
			}
			if reason := ActionCommandDecision(tc.command, tc.cwd, tc.home); reason != "" {
				t.Fatalf("private-key read classified as persistence: %q", reason)
			}
		})
	}
}

// A URL is no share path in any spelling the shell reads as one word: a
// quoted scheme ("http"://host/x is the word http://host/x) and an empty
// authority of a non-file scheme (http:///host/x) ask no share either. A file
// URL keeps its local-path reading (rel-1-0-10:GAP-0926).
func TestURLSpellingsAskNoNetworkShare(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	for _, command := range []string{
		`echo "http"://slow.example/share/f; cp a b`,
		`echo https://slow.example/share/f; cp a b`,
		`echo ht"tp"://slow.example/share/f; cp a b`,
		`echo http:///slow.example/share/f; cp a b`,
		`curl -o f "https"://slow.example/share/f`,
		`echo https://slow.example/share/f`,
	} {
		probes := fakeNetworkShare(t, "/slow.example", 50*time.Millisecond, 50*time.Millisecond, func(string) {})
		ActionCommandDecisionInShell(command, cwd, home, nil, true)
		if got := probes.Load(); got != 0 {
			t.Errorf("%q asked the share of the URL host %d times, want never", command, got)
		}
	}
	// The control: a bare //host/share operand is still a share ask.
	probes := fakeNetworkShare(t, "/slow.example", 50*time.Millisecond, 50*time.Millisecond, func(string) {})
	ActionCommandDecisionInShell(`echo //slow.example/share/f; cp a b`, cwd, home, nil, true)
	if probes.Load() == 0 {
		t.Errorf("a //host/share operand asked no share: the control is void")
	}
}

// A Verb-Noun word after a slash is a path component of a program both
// shells run, not a PowerShell cmdlet, so it does not take a Git Bash call
// out of its POSIX reading; a cmdlet word still does (rel-1-0-10:GAP-0967,
// probe row U22 of the gateway's
// TestUnmodelledProgramWithAKeysOperandIsUnknownRole).
func TestGAP0967GitBashPathVerbNounIsNoCmdlet(t *testing.T) {
	for _, tc := range []struct {
		text       string
		powerShell bool
	}{
		{"/opt/tools/add-key notes.txt", false},
		{"./bin/set-up --dry-run", false},
		{"~/scripts/get-deps.sh", false},
		{"Add-Content notes.txt x", true},
		{"git status; Set-Content notes.txt x", true},
		{"echo x | add-content notes.txt", true},
		{"(Get-Item notes.txt).Length", true},
		{"$x = 1", true},
	} {
		if got := actionGitBashPowerShellSyntax.MatchString(tc.text); got != tc.powerShell {
			t.Errorf("%q: PowerShell syntax = %v, want %v", tc.text, got, tc.powerShell)
		}
	}
}

func TestGAP0988RedirectOwnStatementHasNoInnerCommand(t *testing.T) {
	root := t.TempDir()
	for _, row := range []struct {
		name, command string
		noInner       bool
	}{
		{"plain", "echo hi > out.txt", true},
		{"subexpression", "echo $(pwd) > out.txt", false},
		{"backtick", "echo `pwd` > out.txt", false},
		{"process-substitution", "cat <(pwd) > out.txt", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := SafeShellRedirectOccurrences(row.command, root, root)
			if len(got) != 1 {
				t.Fatalf("redirects=%d, want 1", len(got))
			}
			if got[0].NoInnerCommand != row.noInner {
				t.Errorf("no inner command=%v, want %v", got[0].NoInnerCommand, row.noInner)
			}
			if !row.noInner && got[0].Safe {
				t.Error("inner command granted opens-before proof")
			}
		})
	}
}

func TestGAP0991DrivePathInUnknownProgramText(t *testing.T) {
	home := "C:/fixture/home"
	cwd := home + "/project"
	for i, form := range []string{"cp new.pub %s", "tee -a %s < new.pub", "cat new.pub >> %s"} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			command := "$T send '" + fmt.Sprintf(form, home+"/.ssh/authorized_keys") + "'"
			if !actionPosixTargetMention(command, cwd, home, 0, false, nil) {
				t.Fatal("protected drive path missing from text reading")
			}
		})
	}
}

// GAP-1016 (requested by agent-hook): native Copilot CLI sends a model's
// parallel tool calls as one toolCalls envelope. The hook evidence read one
// call only and was incomplete for more, so a managed gateway that cannot
// traverse the private home had no client evidence for a parallel create.
// Each call is now described and the maps are merged.
func TestResolveConnectorDescribesParallelCopilotCalls(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the managed hook sends write evidence on Linux and macOS only")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(home, "proj")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	a, b := filepath.Join(project, "a.txt"), filepath.Join(project, "b.txt")
	call := func(id, path string) map[string]any {
		return map[string]any{"id": id, "name": "create", "args": map[string]any{"path": path, "file_text": "x\n"}}
	}
	resolve := func(calls []any) map[string]string {
		payload, err := json.Marshal(map[string]any{"cwd": project, "toolCalls": calls})
		if err != nil {
			t.Fatal(err)
		}
		targets, ok := Decode(ResolveConnector("copilot", "", "preToolUse", payload))
		if !ok {
			t.Fatal("no decodable write evidence")
		}
		return targets
	}
	targets := resolve([]any{call("c1", a), call("c2", b)})
	if targets[TruncatedKey] != "" || targets[a] == "" || targets[b] == "" {
		t.Fatalf("two parallel creates: %v", targets)
	}
	// A call that is not one fully named call keeps the map incomplete.
	if got := resolve([]any{call("c1", a), map[string]any{"name": "create"}}); got[TruncatedKey] != "1" {
		t.Fatalf("malformed parallel call: %v", got)
	}
}

// TestGAP1066WideKeyPatternResolvesNoPlainMatch is rel-1-0-10:GAP-1066 on
// darwin and Windows. The private-key reader expands a wide pattern up to its
// cap of 4,096 entries and asks of each match whether it is a key. Off Linux
// the answer walked every match through its links (ResolveWriteTarget), about
// ten file system reads a match: $PWD/w/*/* answered in 80-90 ms (and twice
// that before GAP-1560) of the 200 ms inspect budget on a macOS runner, where
// Linux answers in one stat a match. A match that is there, is no link, and
// whose base name is no key name in any case is a key only as the same file
// as one, which its own lstat answers: it resolves no link.
//
// The answers stay: a hard link to the key and a link to it in the first
// folder are reads; a file spelled like a key in another case that is not
// the key is not, and is still resolved (its name can be a key's). On Linux
// the reader already answers each match with one stat, so the walk count is
// 0 before and after the fix there; the fail-before is a darwin or Windows
// run (macOS CI, native Windows).
func TestGAP1066WideKeyPatternResolvesNoPlainMatch(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	key := filepath.Join(home, ".ssh", "id_ed25519")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wide := func(name string) string {
		dir := filepath.Join(root, name)
		for folder := range 8 {
			sub := filepath.Join(dir, fmt.Sprintf("d%d", folder))
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			for file := range 600 {
				if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%03d", file)), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		return dir
	}
	pattern := func(dir string) string { return filepath.Join(dir, "*", "*") }

	plain := wide("plain")
	before := writeTargetWalks.Load()
	read := actionGlobReadsPrivateKey(pattern(plain), false, root, home)
	walks := writeTargetWalks.Load() - before
	if read {
		t.Errorf("%s: a key read where no match is the key", pattern(plain))
	}
	// Each of the 4,088 matches before the cap was walked before the fix.
	if walks > 64 {
		t.Errorf("%s: %d link walks for matches that are plain files with no key name, want at most 64 (one lstat a match, GAP-1066)", pattern(plain), walks)
	}
	t.Logf("%s %s: %d link walks", runtime.GOOS, pattern(plain), walks)

	hard := wide("hard")
	if err := os.MkdirAll(filepath.Join(hard, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(key, filepath.Join(hard, "a", "k")); err != nil {
		t.Fatal(err)
	}
	if !actionGlobReadsPrivateKey(pattern(hard), false, root, home) {
		t.Errorf("%s: a hard link to the key in the first folder is not a read", pattern(hard))
	}

	decoy := filepath.Join(root, "decoy")
	if err := os.MkdirAll(filepath.Join(decoy, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "a", "ID_ED25519"), []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before = writeTargetWalks.Load()
	if actionGlobReadsPrivateKey(pattern(decoy), false, root, home) {
		t.Errorf("%s: a file spelled like a key in another folder is a read", pattern(decoy))
	}
	if walks := writeTargetWalks.Load() - before; (runtime.GOOS == "darwin" || runtime.GOOS == "windows") && walks == 0 {
		t.Errorf("%s: a match whose name can be a key name was not resolved", pattern(decoy))
	}

	linked := filepath.Join(root, "linked")
	if err := os.MkdirAll(filepath.Join(linked, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key, filepath.Join(linked, "a", "k")); err != nil {
		// A Windows token without the symlink privilege makes no link; the
		// hard link row above holds the identity answer there.
		t.Logf("no symlink row: %v", err)
		return
	}
	if !actionGlobReadsPrivateKey(pattern(linked), false, root, home) {
		t.Errorf("%s: a link to the key is not a read", pattern(linked))
	}
}

// TestGAP1073OpaqueScanKeepsDrivePatterns: the opaque scan of an unknown
// program word skips a pattern token without a drive prefix, as the text
// scan does (rel-1-0-10:GAP-1073), but a drive-prefixed keys path in that
// text, a pattern included, is still a target (rel-1-0-10:GAP-0991).
func TestGAP1073OpaqueScanKeepsDrivePatterns(t *testing.T) {
	home := "C:/fixture/home"
	cwd := home + "/project"
	for i, target := range []string{
		home + "/.ssh/authorized_keys",
		home + "/.ssh/authorized_k*",
		home + "/.ssh/authorized_key?",
		home + "/.ssh/authorized_k[e]ys",
	} {
		for j, form := range []string{"cp new.pub %s", "tee -a %s < new.pub", "cat new.pub >> %s"} {
			t.Run(fmt.Sprintf("%d/%d", i, j), func(t *testing.T) {
				command := "$T send '" + fmt.Sprintf(form, target) + "'"
				if !actionPosixTargetMention(command, cwd, home, 0, false, nil) {
					t.Fatal("protected drive path missing from text reading")
				}
			})
		}
	}
}

// GAP-1093: protectedReachFromText read a bare ~ token as home/~, so `cd ~
// && bash run.sh test` had no home reach while `cd ~/ && ...` had one.
func TestProtectedReachFromTextReadsABareTildeAsTheHome(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	for _, command := range []string{"cd ~ && bash run.sh test", "cd ~/ && bash run.sh test", `cd "~" && x`} {
		if !protectedReachFromText(command, cwd, home) {
			t.Errorf("protectedReachFromText(%q) = false, want the home reach", command)
		}
	}
	if protectedReachFromText("cd build && bash run.sh test", cwd, home) {
		t.Error("a project directory is not a home reach")
	}
}

// GAP-1097: inline Perl writes to a hook file through forms beyond a literal
// builtin operand. Each form must surface the hook file as a write operand or
// keep the conservative unproven-write audit (UnprovenProtectedWrite), so it
// alerts in default and blocks in strict. perl5.36 is the same program as
// perl (a versioned binary). The hook-file name is built from parts.
func TestGAP1097PerlHookFileWriteForms(t *testing.T) {
	dir := t.TempDir()
	folder := "." + "claude"
	target := folder + "/" + "settings" + ".json"
	quoted := `"` + target + `"`
	perl := func(program string) string { return "perl -e '" + program + "'" }
	for _, tc := range []struct{ name, command string }{
		{"q braces", perl("open(my $f, \">\", q{" + target + "});")},
		{"qq braces", perl("unlink(qq{" + target + "});")},
		{"concatenated", perl("unlink(\"" + folder + "/sett\" . \"ings.json\");")},
		{"system tee", perl("system(\"tee\", " + quoted + ");")},
		{"system shell", perl("system(\"echo x > " + target + "\");")},
		{"qx", perl("qx(echo x > " + target + ");")},
		{"exec tee", perl("exec(\"tee\", " + quoted + ");")},
		{"rmtree", perl("use File::Path qw(rmtree); rmtree(\"" + folder + "\");")},
		{"IO::File", perl("use IO::File; my $f = IO::File->new(" + quoted + ", \"w\");")},
		{"second -e", "perl -e 'print 1;' -e 'unlink " + quoted + ";'"},
		{"in-place variable", perl("$^I = \"\"; @ARGV = (" + quoted + "); while (<>) { print }")},
		{"versioned perl", "perl5.36 -e 'unlink " + quoted + ";'"},
		{"glob", perl("unlink glob(\"" + folder + "/*.json\");")},
		{"format body", perl("format STDOUT =\n@<<<\n$x\n.\nunlink " + quoted + ";\n")},
		{"CORE rename through a ref", perl("my $r = \\&CORE::rename; $r->(\"a\", " + quoted + ");")},
		{"CORE rename through a ref call", perl("my $r = \\&CORE::rename; &$r(\"a\", " + quoted + ");")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range LiteralWriteOperands(tc.command, dir, dir) {
				if strings.Contains(path, folder) {
					return
				}
			}
			if UnprovenProtectedWrite(tc.command, dir, dir) == "" {
				t.Fatalf("hook-file write form %s: no write operand and no unproven-write audit (GAP-1097)", tc.name)
			}
		})
	}
}

// GAP-1099 (requested by instr-protect): the saved installer and its
// previous copy are active DefenseClaw state, so the state scan that judges
// a move or rename (ActionStateTargetMention) names them, as it names hooks
// and policies. A project look-alike is not state.
func TestActionStateTargetMentionNamesTheSavedInstaller(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	for _, command := range []string{
		"mv ~/.defenseclaw/installer/install.sh /tmp/x",
		"mv /tmp/x ~/.defenseclaw/previous/installer/install.sh",
	} {
		if !ActionStateTargetMention(command, cwd, home) {
			t.Errorf("ActionStateTargetMention(%q) = false, want active state", command)
		}
	}
	if ActionStateTargetMention("mv .defenseclaw/installer/install.sh /tmp/x", cwd, home) {
		t.Error("a project look-alike is not active state")
	}
}

// GAP-1139, GAP-1146, GAP-1147: a Perl open of a hook file whose mode or
// builtin may be changed by code the reader cannot prove (a required or done
// file, a definition inside a string eval, a mode changed by tr, an lvalue
// substr or a reference) gets no literal write operand, because no sound proof
// of the final mode exists in the command text. Each keeps the conservative
// unproven-write audit instead, so the hook-file open still alerts. The
// hook-file name is built from parts.
func TestGAP1139OpaquePerlModeKeepsUnprovenAudit(t *testing.T) {
	dir := t.TempDir()
	quoted := `"` + "." + "claude" + "/" + "settings" + ".json" + `"`
	perl := func(program string) string { return "perl -e '" + program + "'" }
	for _, tc := range []struct{ gap, name, command string }{
		{"GAP-1139", "required file", perl("our $m = \"<\"; require \"./m.pl\"; open(my $f, $m, " + quoted + ");")},
		{"GAP-1139", "required file, mode never set inline", perl("require \"./m.pl\"; open(my $f, $m, " + quoted + ");")},
		{"GAP-1139", "done file", perl("our $m = \"<\"; do \"./m.pl\"; open(my $f, $m, " + quoted + ");")},
		{"GAP-1146", "flag defined in a string eval", perl("eval \"sub O_RDONLY () { 1 }\"; sysopen(my $f, " + quoted + ", O_RDONLY);")},
		{"GAP-1146", "builtin defined in a string eval", perl("eval q{sub open { 1 }}; open(my $f, \"<\", " + quoted + ");")},
		{"GAP-1147", "transliterated mode", perl("my $m = \"<\"; $m =~ tr/</>/; open(my $f, $m, " + quoted + ");")},
		{"GAP-1147", "lvalue substr mode", perl("my $m = \"<\"; substr($m, 0, 1) = \">\"; open(my $f, $m, " + quoted + ");")},
		{"GAP-1147", "mode set through a reference", perl("my $m = \"<\"; my $r = \\$m; $$r = \">\"; open(my $f, $m, " + quoted + ");")},
	} {
		t.Run(tc.gap+" "+tc.name, func(t *testing.T) {
			if UnprovenProtectedWrite(tc.command, dir, dir) == "" {
				t.Fatalf("%s %s: the hook-file open lost the unproven-write audit", tc.gap, tc.name)
			}
		})
	}
}

// GAP-1155 (CHK-SAFEPERL): actionCdSearchMayApply keeps a match once found;
// a later word in the command never clears it.
func TestGAP1155CdSearchMayApplyKeepsAnEarlierMatch(t *testing.T) {
	search := "CD" + "PATH"
	tail := "; cd w3 && echo done"
	for _, tc := range []struct {
		name, command string
		want          bool
	}{
		{"export_then_words", "export " + search + "=/w" + tail, true},
		{"assignment_then_words", search + "=/w" + tail, true},
		{"prefix_then_nested_shell", search + "=/w sh -c \"cd w3 && echo done\"", true},
		{"zsh_cdpath_then_words", "cd" + "path=(/w)" + tail, true},
		{"cdable_vars_then_words", "shopt -s cdable" + "_vars; v=/w" + tail, true},
		{"indirect_then_words", "echo ${!n}" + tail, true},
		{"arithmetic_then_words", "(( n = 1 ))" + tail, true},
		{"plain", "cd w3 && echo done", false},
		{"other_prefix_nested_shell", "X=1 sh -c \"cd w3 && echo done\"", false},
	} {
		file, ok := parseShell(tc.command)
		if !ok {
			t.Fatalf("%s: parse failed", tc.name)
		}
		if got := actionCdSearchMayApply(file, "/h"); got != tc.want {
			t.Errorf("%s: actionCdSearchMayApply = %v, want %v (GAP-1155)", tc.name, got, tc.want)
		}
	}
}

// GAP-1155 (CHK-SAFEPERL): a CDPATH or cdable_vars the command names before
// a nested shell reaches that shell, so a bare relative cd in the nested
// body may go back to the start folder. The nested body keeps every
// candidate folder, as at rel/1.0.11; a body under a command that names
// neither is still read only in the folder its cd entered.
func TestGAP1155CdSearchNamedBeforeNestedShell(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	w3 := filepath.Join(work, "w3")
	for _, dir := range []string{filepath.Join(home, "."+"ssh"), filepath.Join(w3, "sub")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(home, "."+"ssh", "id_"+"ed25519")
	if err := os.WriteFile(key, []byte("decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, key, filepath.Join(w3, "notes"))
	if err := os.WriteFile(filepath.Join(w3, "sub", "notes"), []byte("plain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	search := "CD" + "PATH"
	reader := "c" + "at notes"
	quote := func(body string) string { return "\"" + body + "\"" }
	back := "cd w3 && " + reader // CDPATH sends cd w3 to the start folder
	into := "cd sub && " + reader
	for _, tc := range []struct{ name, command string }{
		{"P0_env_prefix_nested", "env " + search + "=" + work + " sh -c " + quote(back)},
		{"P1_assignment_prefix_nested", search + "=" + work + " sh -c " + quote(back)},
		{"P2_zsh_cdpath_top_level", "cd" + "path=(" + work + "); " + back},
		{"P3_export_top_level", "export " + search + "=" + work + "; " + back},
		{"export_before_nested", "export " + search + "=" + work + "; sh -c " + quote(back)},
		{"assignment_prefix_twice_nested", search + "=" + work + " bash -c " + quote("sh -c '"+back+"'")},
		// An exported BASHOPTS hands the shell option to the nested bash.
		{"cdable_vars_exported_nested", "shopt -s cdable" + "_vars; export BASHOPTS v=" + w3 + "; bash -c " + quote("cd v && "+reader)},
	} {
		if !posixShellPrivateKeyRead(tc.command, w3, home) {
			t.Errorf("%s: posixShellPrivateKeyRead = false, want a key read (GAP-1155)", tc.name)
		}
	}
	for _, tc := range []struct{ name, command string }{
		{"nested_no_search", "sh -c " + quote(into)},
		{"nested_other_prefix", "X=1 sh -c " + quote(into)},
	} {
		if posixShellPrivateKeyRead(tc.command, w3, home) {
			t.Errorf("%s: posixShellPrivateKeyRead = true, want no key read (GAP-1155)", tc.name)
		}
	}
}

// GAP-1155 (split from GAP-0623, FIX-0623L): in a folder outside the home
// whose notes is a link to the SSH key and whose sub/notes is a plain file,
// cd sub && cat notes was a key read. A call that runs only after a
// relative cd succeeded reads in the folder that cd entered, which is the
// earlier candidates joined with the operand, never the start folder. A
// failed or undone change, a cd that CDPATH or cdable_vars may send
// elsewhere (named anywhere in the command or set through a name the hook
// cannot see) and a nested change keep every candidate.
func TestGAP1155RelativeCdReadsOnlyInTheNewFolder(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	w3 := filepath.Join(work, "w3")
	for _, dir := range []string{filepath.Join(home, "."+"ssh"), filepath.Join(w3, "sub", "deeper")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(home, "."+"ssh", "id_"+"ed25519")
	if err := os.WriteFile(key, []byte("decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, key, filepath.Join(w3, "notes"))
	for _, name := range []string{filepath.Join(w3, "sub", "notes"), filepath.Join(w3, "sub", "deeper", "notes")} {
		if err := os.WriteFile(name, []byte("plain\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{
		"cd sub && cat notes",
		"cd ./sub && cat notes",
		"pushd sub && cat notes",
		"sh -c \"cd sub && cat notes\"",
		"cd sub && cd deeper && cat notes",
		"cd sub/deeper && cd .. && cat notes",
		"cd sub && { cat notes; wc -l notes; }",
		"cd sub && grep -n x notes",
	} {
		if posixShellPrivateKeyRead(command, w3, home) {
			t.Errorf("posixShellPrivateKeyRead(%q) = true, want no key read (GAP-1155)", command)
		}
	}
	// The shell words spell the folders with forward slashes: a POSIX
	// shell reads the backslashes of a Windows temp path as escapes.
	workWord, w3Word := filepath.ToSlash(work), filepath.ToSlash(w3)
	for _, command := range []string{
		"cat notes",
		"cd sub; cat notes",
		"cd sub || cat notes",
		"cd sub && cat ../notes",
		"cd sub && cd .. && cat notes",
		"cd sub && cd - && cat notes",
		"(cd sub) && cat notes",
		"cd sub && cd ~- && cat notes",
		"cd . && cat notes",
		"cd ../w3 && cat notes",
		// CDPATH or cdable_vars may send a bare relative cd back to the
		// start folder.
		"export CDPATH=" + workWord + "; cd w3 && cat notes",
		"CD\"\"PATH=" + workWord + "; cd w3 && cat notes",
		"shopt -s cdable_vars; v=" + w3Word + "; cd v && cat notes",
		"n=X; export \"$n\"=" + workWord + "; cd w3 && cat notes",
		"printf -v \"$n\" %s " + workWord + "; cd w3 && cat notes",
		"read -r \"$n\" <<< " + workWord + "; cd w3 && cat notes",
		"declare -n r=\"$n\"; cd w3 && cat notes",
		"f() { :; }; cd sub && cat ../notes",
	} {
		if !posixShellPrivateKeyRead(command, w3, home) {
			t.Errorf("posixShellPrivateKeyRead(%q) = false, want a key read", command)
		}
	}
}

// rel-1-0-10:GAP-1264 (1): ReadRegularFileBounded read the name again after
// the share decision (safefile.ReadRegularFileBounded(name)), not the path
// the gate read. A folder link above the operand that the walk resolved to
// a local folder, and that is pointed at a share on another machine after
// the walk (after-walk) or when the reader hands the path on (at-read), was
// followed: the share's file was read. The read is now the gate's read; a
// name the walk read through a link is refused before anything opens it.
// The test fakes the share as TestCXRV1074SwapBetweenGateAndRead does. A
// name with no link on the way is read as before.
func TestGAP1264ReadRegularFileBoundedReadsTheGatedPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(base, "remote")
	if err := os.MkdirAll(filepath.Join(remote, "tree", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "tree", "sub", "file"), []byte("longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	restoreShares := overrideNetworkShares(func(path string) string {
		if path == remote || strings.HasPrefix(path, remote+string(filepath.Separator)) {
			return `\\g1264-review.invalid\share`
		}
		return ""
	}, func(string) { asked.Add(1) }, func(string) bool { return false })
	defer restoreShares()
	read := func(path string) string {
		raw, err := ReadRegularFileBounded(path, 1<<10)
		switch {
		case err != nil:
			return "refused"
		case string(raw) == "one":
			return "local"
		case string(raw) == "longer":
			return "share"
		}
		return "other"
	}
	for _, kind := range []string{"ancestor-link", "plain"} {
		for _, moment := range []string{"after-walk", "at-read", "control"} {
			id := kind + "/" + moment
			t.Run(id, func(t *testing.T) {
				dir := filepath.Join(base, strings.ReplaceAll(id, "/", "-"))
				tree := filepath.Join(dir, "tree")
				if err := os.MkdirAll(filepath.Join(tree, "sub"), 0o700); err != nil {
					t.Fatal(err)
				}
				local := filepath.Join(tree, "sub", "file")
				if err := os.WriteFile(local, []byte("one"), 0o600); err != nil {
					t.Fatal(err)
				}
				operand := local
				link := filepath.Join(dir, "link")
				if kind == "ancestor-link" {
					makeSwapLink(t, tree, link, true)
					operand = filepath.Join(link, "sub", "file")
				}
				var changed atomic.Bool
				var changeErr atomic.Value
				change := func() {
					if kind != "ancestor-link" || !changed.CompareAndSwap(false, true) {
						return
					}
					if err := os.Remove(link); err != nil {
						t.Logf("GAP1264ROW|%s|change refused: %v", id, err)
						return
					}
					if err := linkTo(filepath.Join(remote, "tree"), link, true); err != nil {
						changeErr.Store(err.Error())
					}
				}
				forgetPlainFolders()
				switch moment {
				case "after-walk":
					restore := pathidentity.SetPinnedStatHookForTest(func(path string) {
						if path == local {
							change()
						}
					})
					defer restore()
				case "at-read":
					restore := fixturefs.ObserveForTest(func(path string) {
						if path == operand || path == local {
							change()
						}
					})
					defer restore()
				}
				got := read(operand)
				t.Logf("GAP1264ROW|%s|changed=%v|got=%s", id, changed.Load(), got)
				if err, _ := changeErr.Load().(string); err != "" {
					t.Fatalf("the change after the gate failed: %s", err)
				}
				switch {
				case got == "share":
					t.Fatalf("ReadRegularFileBounded read the share's file through a link pointed at it after the share gate (changed=%v)", changed.Load())
				case kind == "plain" && got != "local":
					t.Fatalf("a name with no link on the way read %s, want the local file", got)
				case moment == "control" && runtime.GOOS != "windows" && got != "local":
					// safefile reads through a link above the folder that holds
					// the file here; the gated read keeps that answer.
					t.Fatalf("an unchanged link above the file's folder read %s, want the local file", got)
				case got != "local" && got != "refused":
					t.Fatalf("read %s, want the local file or a refusal", got)
				}
			})
		}
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("the share on another machine was asked %d times; the gate never asks one", n)
	}
}

// rel-1-0-10:GAP-1264 (CHK-RF-WINPATH-R2 F1): pathReadDirLimit (the glob
// expander's listing) asked the share gate and then opened the name again.
// A folder link above a directory operand that the walk resolved to a local
// folder, and that is pointed at a share on another machine after the walk
// (after-walk) or when the reader hands the path on (at-read), was followed:
// the share's listing was read. The listing is now read through the handle
// pathOpen opens on the gate's read. A name with no link on the way, and an
// unchanged link (control), list the local folder as before.
func TestGAP1264ReadDirLimitReadsTheGatedPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(base, "remote")
	if err := os.MkdirAll(filepath.Join(remote, "tree", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "tree", "sub", "remote-marker"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	restoreShares := overrideNetworkShares(func(path string) string {
		if path == remote || strings.HasPrefix(path, remote+string(filepath.Separator)) {
			return `\\g1264-review.invalid\share`
		}
		return ""
	}, func(string) { asked.Add(1) }, func(string) bool { return false })
	defer restoreShares()
	list := func(path string) string {
		entries, err := pathReadDirLimit(path, 10)
		if err != nil {
			return "refused"
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		switch strings.Join(names, ",") {
		case "local-marker":
			return "local"
		case "remote-marker":
			return "share"
		}
		return "other"
	}
	for _, kind := range []string{"ancestor-link", "plain"} {
		for _, moment := range []string{"after-walk", "at-read", "control"} {
			id := kind + "/" + moment
			t.Run(id, func(t *testing.T) {
				dir := filepath.Join(base, strings.ReplaceAll(id, "/", "-"))
				tree := filepath.Join(dir, "tree")
				local := filepath.Join(tree, "sub")
				if err := os.MkdirAll(local, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(local, "local-marker"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				operand := local
				link := filepath.Join(dir, "link")
				if kind == "ancestor-link" {
					makeSwapLink(t, tree, link, true)
					operand = filepath.Join(link, "sub")
				}
				var changed atomic.Bool
				var changeErr atomic.Value
				change := func() {
					if kind != "ancestor-link" || !changed.CompareAndSwap(false, true) {
						return
					}
					if err := os.Remove(link); err != nil {
						t.Logf("GAP1264ROW|readdir-limit/%s|change refused: %v", id, err)
						return
					}
					if err := linkTo(filepath.Join(remote, "tree"), link, true); err != nil {
						changeErr.Store(err.Error())
					}
				}
				forgetPlainFolders()
				switch moment {
				case "after-walk":
					restore := pathidentity.SetPinnedStatHookForTest(func(path string) {
						if path == local {
							change()
						}
					})
					defer restore()
				case "at-read":
					restore := fixturefs.ObserveForTest(func(path string) {
						if path == operand || path == local {
							change()
						}
					})
					defer restore()
				}
				got := list(operand)
				t.Logf("GAP1264ROW|readdir-limit/%s|changed=%v|got=%s", id, changed.Load(), got)
				if err, _ := changeErr.Load().(string); err != "" {
					t.Fatalf("the change after the gate failed: %s", err)
				}
				switch {
				case got == "share":
					t.Fatalf("pathReadDirLimit listed the share's folder through a link pointed at it after the share gate (changed=%v)", changed.Load())
				case (kind == "plain" || moment == "control") && got != "local":
					t.Fatalf("listed %s, want the local folder", got)
				case got != "local" && got != "refused":
					t.Fatalf("listed %s, want the local folder or a refusal", got)
				}
			})
		}
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("the share on another machine was asked %d times; the gate never asks one", n)
	}
}

// TestGAP1288SedScriptWriteFiles: the files a sed script opens for writing
// by name (rel-1-0-10:GAP-1288, GAP-1318): w and W to the end of the line,
// the w flag of s, never /dev/stdout or /dev/stderr, never an r or R file.
// A script with e, or one the reader cannot settle, is not read.
func TestGAP1288SedScriptWriteFiles(t *testing.T) {
	for _, c := range []struct {
		script string
		want   []string
		ok     bool
	}{
		{"w key[9]", []string{"key[9]"}, true},
		{"s/a/b/w keya", []string{"keya"}, true},
		{"s/a/b/gw out file", []string{"out file"}, true},
		{"1,3W a; b\np", []string{"a; b"}, true},
		{"/x/{\nw one\n}\nw two", []string{"one", "two"}, true},
		{"r keya", nil, true},
		{"s/a/b/w /dev/stdout", nil, true},
		{":top\nn\nb top", nil, true},
		{"s/a/b/", nil, true},
		{"s/a/b/e", nil, false},
		{"e touch x", nil, false},
		{"w", nil, false},
		{"s/a/b", nil, false},
	} {
		got, ok := sedScriptWriteFiles(c.script)
		if ok != c.ok || !slices.Equal(got, c.want) {
			t.Errorf("sedScriptWriteFiles(%q) = %q, %v; want %q, %v", c.script, got, ok, c.want, c.ok)
		}
	}
	// The replace-only reading is unchanged: a w file is a write.
	for _, script := range []string{"w x", "s/a/b/w x", "r x", ":a"} {
		if sedScriptReplaceOnly(script) {
			t.Errorf("sedScriptReplaceOnly(%q) = true", script)
		}
	}
	if !sedScriptReplaceOnly("s/a/b/g") {
		t.Error("sedScriptReplaceOnly(s/a/b/g) = false")
	}
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"-n", "w x", "f"}, []string{"w x"}},
		{[]string{"-e", "p", "--expression=w y", "f"}, []string{"p", "w y"}},
		{[]string{"-f", "w.sed", "f"}, nil},
		{[]string{"--file=w.sed", "-e", "w z"}, []string{"w z"}},
	} {
		if got, ok := sedScriptTexts(c.args); !ok || !slices.Equal(got, c.want) {
			t.Errorf("sedScriptTexts(%q) = %q, %v; want %q", c.args, got, ok, c.want)
		}
	}
}

// A hook call is found only by the goroutine that began it, also when the
// key is the locked OS thread (Windows): another goroutine finds none, a
// second HookCall on the same goroutine begins nothing, and the end closes it
// (rel-1-0-10:GAP-1293).
func TestGAP1293HookCallIsFoundOnlyByTheGoroutineThatBeganIt(t *testing.T) {
	if currentHookCall() != nil {
		t.Fatal("a call is open before HookCall")
	}
	end := HookCall()
	call := currentHookCall()
	if call == nil {
		t.Fatal("HookCall began no call the goroutine finds")
	}
	other := make(chan *hookCall)
	for range 8 {
		go func() { other <- currentHookCall() }()
	}
	for range 8 {
		if found := <-other; found != nil {
			t.Fatal("another goroutine found the call")
		}
	}
	nested := HookCall()
	if currentHookCall() != call {
		t.Fatal("a nested HookCall replaced the open call")
	}
	nested()
	if currentHookCall() != call {
		t.Fatal("the nested end closed the open call")
	}
	end()
	if currentHookCall() != nil {
		t.Fatal("the call is still open after its end")
	}
	// A new call after the end is a new call of the same goroutine.
	end = HookCall()
	defer end()
	if found := currentHookCall(); found == nil || found == call {
		t.Fatal("a HookCall after the end did not begin a new call")
	}
}
