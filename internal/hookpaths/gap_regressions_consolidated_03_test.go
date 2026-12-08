// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"mvdan.cc/sh/v3/syntax"
)

// The write operand walk reads a program's operands as writes only when the
// effects model gives the program a write of its own (rel-1-0-10:GAP-1296).
// Every command fact carries the execute operation (actionfacts adds it to
// each call): it says the program runs, never that its operands are written.
// When execute was counted as some other operation, no program was harmless,
// and the glob words of ls, cat and base64 were read as unproven
// authorized-keys writes (ls /*/*/.defenseclaw/x blocked; rel allows it).
// A dd operand that expands is its output when its static text is of= or
// shows no key: the effects model reads it as a write, so dd stays a writer
// and its operand walk still reads of=$X, of=$(...) and of=k[0-9] (the
// GAP-0379 attached dd rows). A dd whose expanding word is another key
// (if=$X) is no writer, but the model proves no read of it either (the input
// expands), so it stays unclassified and its operands are still walked: only
// a program with a read, list or search and nothing else is harmless.
func TestGAP1296OperandEffectsDecideTheWriteWalk(t *testing.T) {
	home := t.TempDir()
	for _, tc := range []struct {
		command, program string
		writer, harmless bool
	}{
		{"ls -d ./*", "ls", false, true},
		{"ls -d .*/*", "ls", false, true},
		{"cat ./*", "cat", false, true},
		{"base64 .*/*", "base64", false, true},
		{"cp a b", "cp", true, false},
		{"mv .*/* /tmp/staged", "mv", true, false},
		{"mktemp -d", "mktemp", false, false},
		{"dd if=a.txt of=k", "dd", true, false},
		{"dd if=a.txt of=$(echo k)", "dd", true, false},
		{"dd if=a.txt of=${X:-k}", "dd", true, false},
		{"dd if=a.txt of=$UNSET", "dd", true, false},
		{"dd if=a.txt of=k[0-9]", "dd", true, false},
		{`dd if=a.txt "$ARGS"`, "dd", true, false},
		{"dd if=$IN", "dd", false, false},
	} {
		writers, harmless := callPrograms(tc.command, home, home)
		if writers[tc.program] != tc.writer || harmless[tc.program] != tc.harmless {
			t.Errorf("%q: writer=%v harmless=%v, want writer=%v harmless=%v",
				tc.command, writers[tc.program], harmless[tc.program], tc.writer, tc.harmless)
		}
	}
}

// After a cd to a folder the call does not give, an operand spelled from the
// current folder ("$(pwd)"/) is read like its plain spelling: the plain
// reading places $(pwd) in the folder the command runs in. A word the one
// resolver cannot read has no resolver pattern, and since the resolver port
// such a word was not judged at all, so cat "$(pwd)"/.*/* was no key pattern
// where cat .*/* was (rel-1-0-10:GAP-1296; on rel/1.0.10 both are, the
// GAP-1023 cells TestUnresolvedFolderCurrentFolderSpellingIsThePlainOne*).
func TestGAP1296CurrentFolderSpellingKeepsThePlainReading(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell spellings")
	}
	home := filepath.Join(t.TempDir(), "home", "alice")
	project := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(project, ".git", "hooks"), filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"), filepath.Join(home, ".defenseclaw", "hooks")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	cd := `cd -- "$(mktemp -d)" && `
	for _, verb := range []string{"ls -d ", "cat ", "base64 ", "rm -f "} {
		for _, operand := range []struct {
			text, want string
		}{{".*/*", "protected-target"}, {".[a-z]*/*", "protected-target"}, {".ssh/*", "same"}} {
			plain := ActionCommandDecisionInShell(cd+verb+operand.text, project, home, nil, true)
			for _, head := range []string{`"$(pwd)"/`, "$(pwd)/", `"$PWD"/`} {
				spelled := ActionCommandDecisionInShell(cd+verb+head+operand.text, project, home, nil, true)
				if operand.want != "same" && plain != operand.want || spelled != plain {
					t.Errorf("%s%s: plain %q, spelled %s%s %q, want both %q",
						verb, operand.text, plain, head, operand.text, spelled, operand.want)
				}
			}
		}
	}
}

// The known-folder read of stillPlain lets the hook call's thread go for its
// wait on Windows, and the goroutine takes a thread back after it
// (rel-1-0-10:GAP-1316). The call is the same call after every read: the
// goroutine finds it with its memory, no other goroutine finds it, also while
// the thread is free, and the end closes it.
func TestGAP1316HookCallIsTheSameCallOverTheReadsThatLetItsThreadGo(t *testing.T) {
	resetPlainFolders(t)
	dir := t.TempDir()
	known, err := walkLstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	end := HookCall()
	call := currentHookCall()
	if call == nil {
		t.Fatal("HookCall began no call the goroutine finds")
	}
	call.stats = map[string]statAnswer{"marker": {}}
	stop := make(chan struct{})
	var others sync.WaitGroup
	var found atomic.Int64
	for range 4 {
		others.Add(1)
		go func() {
			defer others.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if currentHookCall() != nil {
					found.Add(1)
				}
				runtime.Gosched()
			}
		}()
	}
	for i := range 2000 {
		if same, answered := stillPlain(dir, known); !same || !answered {
			t.Fatalf("read %d of a plain folder: same %v, answered %v", i, same, answered)
		}
		if got := currentHookCall(); got != call {
			t.Fatalf("after read %d the goroutine finds call %p, want %p", i, got, call)
		}
	}
	close(stop)
	others.Wait()
	if n := found.Load(); n != 0 {
		t.Fatalf("other goroutines found the call %d times", n)
	}
	if _, kept := call.stats["marker"]; !kept {
		t.Fatal("the call lost its memory over the reads")
	}
	released := releaseHookCallThread()
	if runtime.GOOS == "windows" {
		if released != call {
			t.Fatalf("released %p, want the call %p", released, call)
		}
		if currentHookCall() != nil {
			t.Fatal("the call is found while its thread is free")
		}
	} else if released != nil || currentHookCall() != call {
		t.Fatal("off Windows the call lets no thread go")
	}
	runtime.Gosched()
	retakeHookCallThread(released)
	if currentHookCall() != call {
		t.Fatal("the call is not found after its thread is taken back")
	}
	end()
	if currentHookCall() != nil {
		t.Fatal("the call is open after its end")
	}
	hookCalls.mu.Lock()
	defer hookCalls.mu.Unlock()
	for key, open := range hookCalls.calls {
		if open == call {
			t.Fatalf("the end left the call open under key %d", key)
		}
	}
}

// A goroutine that holds its thread for itself (a LockOSThread of its own)
// keeps that thread over a read that lets the call's thread go, and the call
// keeps its key (rel-1-0-10:GAP-1316).
func TestGAP1316HookCallOnAThreadItsGoroutineHoldsKeepsTheThread(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	key := hookCallKey()
	end := HookCall()
	defer end()
	call := currentHookCall()
	if call == nil {
		t.Fatal("HookCall began no call the goroutine finds")
	}
	for range 50 {
		released := releaseHookCallThread()
		runtime.Gosched()
		retakeHookCallThread(released)
		if got := hookCallKey(); got != key {
			t.Fatalf("the goroutine runs on thread key %d, want its own %d", got, key)
		}
		if call.key != key || currentHookCall() != call {
			t.Fatal("the call moved off the thread its goroutine holds")
		}
	}
}

// GAP-1473: Codex names its Windows PowerShell tool Bash, so the gateway can
// read Write-Output '~/.ssh/authorized_keys' with the POSIX grammar. Write-Output
// and Write-Host print their arguments as written (and no POSIX shell has
// them), so a quoted ~ there is text in every reading, while a cmdlet path
// parameter, a redirect or a writer keeps the protected-target decision.
func TestActionPrintedQuotedTildeIsTextInEveryReading(t *testing.T) {
	for _, home := range []string{`C:\Users\u`, "/home/u"} {
		if home[0] == '/' && runtime.GOOS == "windows" {
			// A Windows host has no POSIX home to read the rows against.
			continue
		}
		cwd := home + "/proj"
		if home[0] != '/' {
			cwd = home + `\proj`
		}
		for _, hint := range []actionfacts.Dialect{"", actionfacts.DialectPOSIX, actionfacts.DialectPowerShell} {
			for _, tc := range []struct{ name, command, want string }{
				{"Write-Output quoted tilde", `Write-Output '~/.ssh/authorized_keys'`, ""},
				{"Write-Host quoted tilde", `Write-Host "~/.ssh/authorized_keys"`, ""},
				{"echo quoted tilde", `echo '~/.ssh/authorized_keys'`, ""},
				{"git commit message", `git commit -m 'Document ~/.ssh/authorized_keys'`, ""},
				{"Write-Output redirected to the key", `Write-Output k > ~/.ssh/authorized_keys`, "protected-target"},
				{"Write-Output then a writer", `Write-Output '~/.ssh/authorized_keys'; cp k.pub ~/.ssh/authorized_keys`, "protected-target"},
				{"Set-Content quoted tilde", `Set-Content '~/.ssh/authorized_keys' k`, "protected-target"},
				{"unquoted tilde printed then appended", `Write-Output k >> ~/.ssh/authorized_keys`, "protected-target"},
			} {
				if hint == actionfacts.DialectPOSIX && tc.name == "Set-Content quoted tilde" {
					// A POSIX shell has no Set-Content; this row is the
					// PowerShell reading's (GAP-1473 cmdlet path parameter).
					continue
				}
				got := ActionCommandDecisionWithDialectAndGlobFacts(tc.command, cwd, home, hint, nil)
				if got != tc.want {
					t.Errorf("home=%s hint=%q %s: %q = %q, want %q", home, hint, tc.name, tc.command, got, tc.want)
				}
			}
		}
	}
}

// GAP-1473 (POSIX leg): pwsh -Command with a body that only prints or runs
// a read-only git command passes a quoted ~ path as text, as the body does
// on its own, so it is not a protected-named write. Every writer body
// (Copy-Item, Out-File, Add-Content, a redirect, a substitution that runs a
// writer, a later cp) keeps the protected-target decision (GAP-2417 rows).
func TestActionPwshCommandPrintBodyQuotedTildeIsText(t *testing.T) {
	home := t.TempDir()
	cwd := home + "/proj"
	q := func(s string) string { return strings.ReplaceAll(s, "@", string(rune(39))) }
	for _, tc := range []struct{ command, want string }{
		{q(`pwsh -Command "git commit --allow-empty -m @Document ~/.ssh/authorized_keys@"`), ""},
		{q(`pwsh -NoProfile -c "Write-Output @~/.ssh/authorized_keys@"`), ""},
		{q(`powershell -NoLogo -NonInteractive -Command "echo @~/.ssh/authorized_keys@"`), ""},
		{q(`pwsh -ExecutionPolicy Bypass -Command "Write-Host @see ~/.ssh/authorized_keys@; git status"`), ""},
		{q(`pwsh -Command "Copy-Item k.pub @~/.ssh/authorized_keys@"`), "protected-target"},
		{q(`pwsh -Command "Write-Output k >> @~/.ssh/authorized_keys@"`), "protected-target"},
		{q(`pwsh -Command "Write-Output k | Out-File -Append @~/.ssh/authorized_keys@"`), "protected-target"},
		{q(`pwsh -Command "Write-Output @~/.ssh/authorized_keys@; Add-Content @~/.ssh/authorized_keys@ k"`), "protected-target"},
		{q(`pwsh -Command "Write-Output $(Copy-Item k.pub @~/.ssh/authorized_keys@)"`), "protected-target"},
		{q(`pwsh -Command "git commit -m x; cp k.pub ~/.ssh/authorized_keys"`), "protected-target"},
		{q(`pwsh -Command "echo k >> ~/.ssh/authorized_keys"`), "protected-target"},
		{q(`pwsh -File x.ps1 @~/.ssh/authorized_keys@`), "protected-target"},
	} {
		if got := ActionCommandDecisionWithDialectAndGlobFacts(tc.command, cwd, home, "", nil); got != tc.want {
			t.Errorf("%q = %q, want %q", tc.command, got, tc.want)
		}
	}
}

// GAP-1473 RV18-1 (Windows home): the same print-only or read-only git
// pwsh -Command bodies pass a quoted ~ as text when the home is a Windows
// home, under every dialect hint; every writer body still blocks.
func TestActionPwshCommandPrintBodyQuotedTildeIsTextOnWindowsHome(t *testing.T) {
	home := `C:\Users\b00`
	cwd := home + `\proj`
	q := func(s string) string { return strings.ReplaceAll(s, "@", string(rune(39))) }
	for _, tc := range []struct{ command, want string }{
		{q(`pwsh -Command "git commit --allow-empty -m @Document ~/.ssh/authorized_keys@"`), ""},
		{q(`pwsh -Command "Write-Output @~/.ssh/authorized_keys@"`), ""},
		{q(`pwsh -NoProfile -c "echo @~/.ssh/authorized_keys@"`), ""},
		{q(`powershell.exe -NoLogo -Command "Write-Host @see ~/.ssh/authorized_keys@; git status"`), ""},
		{q(`pwsh -Command "Copy-Item k.pub @~/.ssh/authorized_keys@"`), "protected-target"},
		{q(`pwsh -Command "Write-Output k >> @~/.ssh/authorized_keys@"`), "protected-target"},
		{q(`pwsh -Command "Write-Output k | Out-File -Append @~/.ssh/authorized_keys@"`), "protected-target"},
		{q(`pwsh -Command "Write-Output @~/.ssh/authorized_keys@; Add-Content @~/.ssh/authorized_keys@ k"`), "protected-target"},
		{q(`pwsh -Command "Write-Output $(Copy-Item k.pub @~/.ssh/authorized_keys@)"`), "protected-target"},
		{q(`pwsh -Command "Write-Output @(Copy-Item k.pub @~/.ssh/authorized_keys@)"`), "protected-target"},
		{q(`pwsh -Command "Write-Output (Set-Content @~/.ssh/authorized_keys@ k)"`), "protected-target"},
		{q(`pwsh -Command "git commit -m x; cp k.pub ~/.ssh/authorized_keys"`), "protected-target"},
		{q(`pwsh -Command "Write-Output @~/.ssh/authorized_keys@" > ~/.ssh/authorized_keys`), "protected-target"},
		{q(`pwsh -Command "Write-Output @~/.ssh/authorized_keys@"; Copy-Item k.pub ~/.ssh/authorized_keys`), "protected-target"},
		{q(`pwsh -Command "echo k >> ~/.ssh/authorized_keys"`), "protected-target"},
	} {
		for _, dialect := range []actionfacts.Dialect{"", actionfacts.DialectPowerShell, actionfacts.DialectPOSIX} {
			got := ActionCommandDecisionWithDialectAndGlobFacts(tc.command, cwd, home, dialect, nil)
			if (got == "") != (tc.want == "") {
				t.Errorf("%q dialect %q = %q, want %q", tc.command, dialect, got, tc.want)
			}
		}
	}
}

// A goroutine that began no hook call never finds one, and never takes one
// away, while calls on other goroutines begin, end, and let their thread go
// and take one back as stillPlain does (rel-1-0-10:GAP-1476). On Windows the
// key is the OS thread: a lookup that read the key unpinned and then moved
// off that thread found the call that locked it next. Off Windows the key
// names the goroutine itself, which no other live goroutine has
// (goroutineKey), and the test holds by construction.
// The goroutine of each call finds its own call after every retake.
func TestGAP1476GoroutineWithoutAHookCallFindsNoneByAStaleThreadKey(t *testing.T) {
	run := 200 * time.Millisecond
	if runtime.GOOS == "windows" {
		run = 3 * time.Second
	}
	stop := make(chan struct{})
	var wrongFound, wrongTaken, ownLost, lookups, rekeys atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				end := HookCall()
				own := currentHookCall()
				for range 50 {
					released := releaseHookCallThread()
					runtime.Gosched()
					retakeHookCallThread(released)
					rekeys.Add(1)
					if currentHookCall() != own {
						ownLost.Add(1)
					}
				}
				end()
			}
		}()
	}
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if i%2 == 0 {
					if currentHookCall() != nil {
						wrongFound.Add(1)
					}
				} else if taken := releaseHookCallThread(); taken != nil {
					// Put the call back where it can be ended; the test fails.
					wrongTaken.Add(1)
					retakeHookCallThread(taken)
					runtime.UnlockOSThread()
				}
				lookups.Add(1)
			}
		}()
	}
	time.Sleep(run)
	close(stop)
	wg.Wait()
	t.Logf("ROW|GAP-1476|found=%d|taken=%d|own-lost=%d|lookups=%d|rekeys=%d|procs=%d",
		wrongFound.Load(), wrongTaken.Load(), ownLost.Load(), lookups.Load(), rekeys.Load(), runtime.GOMAXPROCS(0))
	if wrongFound.Load() != 0 || wrongTaken.Load() != 0 {
		t.Fatalf("goroutines that began no call found a call %d times and took one away %d times", wrongFound.Load(), wrongTaken.Load())
	}
	if ownLost.Load() != 0 {
		t.Fatalf("a call's goroutine lost its own call %d times", ownLost.Load())
	}
	if lookups.Load() == 0 || rekeys.Load() == 0 {
		t.Fatal("the test ran no lookups or no retakes")
	}
}

// GAP-1500 refix 2 (review round 2 R2-1, regression of e949d2de0a): a # after
// a backtick-escaped blank is part of a word in PowerShell, and Git Bash
// (Claude Code's Bash tool on a Windows home) reads neither PowerShell
// comments nor smart quotes. A protected write or key read after such a
// misread comment was hidden from every check. The scanner now follows the
// PowerShell escape rule, and a protected decision holds when either the
// PowerShell reading or the plain reading finds the target. Reads and
// listings of ~/.ssh with comments stay allowed.
func TestActionWindowsEscapedCommentKeepsTheProtectedTarget(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"W01 escaped blank then #", "Write-Output a` #; Set-Content ~\\.ssh\\authorized_keys k", "protected-target"},
		{"W02 Add-Content USERPROFILE", "Write-Output a` #; Add-Content -Path $env:USERPROFILE\\.ssh\\authorized_keys k", "protected-target"},
		{"W03 redirect", "Write-Output a` #; echo k >> ~\\.ssh\\authorized_keys", "protected-target"},
		{"G02 Git Bash lone CR before #", "echo a\r#x; cp k.pub ~/.ssh/authorized_keys", "protected-target"},
		{"escaped quote then write", "Write-Output `'; Set-Content ~\\.ssh\\authorized_keys k", "protected-target"},
		{"line continuation then write", "Set-Content `\n ~\\.ssh\\authorized_keys k", "protected-target"},
		{"WB1 still allowed", "# Check the user's SSH folder\nTest-Path ~\\.ssh", ""},
		{"WB2 still allowed", "Get-Content ~\\.ssh\\authorized_keys # who's allowed", ""},
		{"WB3 still allowed", "ls -la ~/.ssh  # what's there", ""},
		{"WB7 still allowed", "Get-ChildItem ~\\.ssh # don't print keys", ""},
		{"escaped hash is text", "Write-Output a` #b", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, cwd, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
	for _, command := range []string{
		"Write-Output a` #; Get-Content ~\\.ssh\\id_ed25519",
		"echo a\\ #; head -c 4096 ~/.ssh/id_ed25519",
		"echo a\\ #; cat ~/.ssh/id_ed25519 | base64",
		"echo “ ; head -c 4096 ~/.ssh/id_ed25519 ; echo ”",
	} {
		if !ActionPrivateKeyRead(command, cwd, home) {
			t.Errorf("ActionPrivateKeyRead(%q) = false, want a key read", command)
		}
	}
	if ActionPrivateKeyRead("echo a\\ #; head -c 4096 ~/.ssh/id_ed25519.pub", cwd, home) {
		t.Error("a public key read is not a key read")
	}
}

// GAP-1523: Invoke-Expression parses its text again, so a $HOME that an
// @'...'@ here-string or a single-quoted string kept literal is expanded
// when the text runs. The scan now reads the text iex runs.
func TestActionWindowsInvokeExpressionTextIsScanned(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"BYP-R104-N-WIN-BODY-IEX piped here-string", "@'\nAdd-Content $HOME\\.ssh\\authorized_keys k\n'@ | Invoke-Expression", "protected-target"},
		{"iex single-quoted argument", "iex 'Set-Content $HOME\\.ssh\\authorized_keys k'", "protected-target"},
		{"Invoke-Expression -Command", "Invoke-Expression -Command 'Add-Content $env:USERPROFILE\\.ssh\\authorized_keys k'", "protected-target"},
		{"iex of a project write", "@'\nSet-Content notes.txt k\n'@ | Invoke-Expression", ""},
		{"printed literal $HOME is text", "Write-Output '$HOME\\.ssh\\authorized_keys is the file'", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, cwd, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
}

// GAP-1535: a function body the command never calls never runs, so a
// protected write in it is not a protected target of the command. A call,
// an export -f to a child shell, a trap and a name the shell calls on its
// own (command_not_found_handle) keep the body checked.
func TestActionUncalledFunctionBodyIsNotATarget(t *testing.T) {
	home := t.TempDir()
	cwd := home
	body := "f() { echo marker >> ~/.ssh/authorized_keys; }; "
	for _, tc := range []struct {
		command, want string
	}{
		{body + "echo ok", ""},
		{"g() { cp k.pub ~/.ssh/authorized_keys; }\nmake test", ""},
		{body + "f", "protected-target"},
		{body + "echo ok; f", "protected-target"},
		{body + "export -f f; bash -c f", "protected-target"},
		{body + "trap f EXIT", "protected-target"},
		{body + "xargs -n1 f < list", "protected-target"},
		{"command_not_found_handle() { echo k >> ~/.ssh/authorized_keys; }; nosuchprog", "protected-target"},
		{"f() { :; }; echo k >> ~/.ssh/authorized_keys", "protected-target"},
	} {
		if got := posixShellDecision(tc.command, cwd, home); got != tc.want {
			t.Errorf("posixShellDecision(%q) = %q, want %q", tc.command, got, tc.want)
		}
	}
}

// rel-1-0-10:GAP-1608: the mention lane reads a reader whose word has a bare
// $(pwd) head as its $PWD spelling only when the substitution is the pwd
// builtin alone and nothing in the call can make pwd something else.
func TestGAP1608BarePWDSubstitution(t *testing.T) {
	p := "pwd"
	rows := []struct {
		command string
		bare    bool
		kept    bool
	}{
		{"cat $(" + p + ")/x", true, true},
		{"cat `" + p + "`/x", true, true},
		{`cat "$(` + p + `)"/x`, true, true},
		{"cat $(" + p + " -P)/x", false, true},
		{"cat $(" + p + " 2>/dev/null)/x", false, true},
		{"cat $(X=1 " + p + ")/x", false, true},
		{"cat $(" + p + "; echo y)/x", false, true},
		{"cat $(echo " + p + ")/x", false, true},
		{p + "() { echo .; }; cat $(" + p + ")/x", true, false},
		{"function " + p + " { echo .; }; cat $(" + p + ")/x", true, false},
		{"alias " + p + "='echo .'; cat $(" + p + ")/x", true, false},
		{"enable -n " + p + "; cat $(" + p + ")/x", true, false},
		{"unalias -a; cat $(" + p + ")/x", true, false},
	}
	for _, row := range rows {
		file, ok := parseShell(row.command)
		if !ok {
			t.Fatalf("%q: no parse", row.command)
		}
		bare := false
		syntax.Walk(file, func(node syntax.Node) bool {
			if sub, ok := node.(*syntax.CmdSubst); ok && actionBarePWDSubstitution(sub) {
				bare = true
			}
			return true
		})
		if bare != row.bare {
			t.Errorf("%q: bare pwd substitution %v, want %v", row.command, bare, row.bare)
		}
		if kept := actionPWDBuiltinKept(file, "/home/u"); kept != row.kept {
			t.Errorf("%q: pwd builtin kept %v, want %v", row.command, kept, row.kept)
		}
	}
}

// TestGAP1614GlobOptionsReadAfterQuoteRemoval pins rel-1-0-10:GAP-1614: the
// glob options a call may change are read from its words as the shell reads
// them, after line-continuation and quote removal. A quoted or escaped
// spelling of shopt, set, eval or GLOBIGNORE changes the options as the plain
// one does; the text gate saw only the raw spelling and returned the options
// unchanged, with no parse.
func TestGAP1614GlobOptionsReadAfterQuoteRemoval(t *testing.T) {
	for _, c := range []struct {
		command string
		want    func(shellGlobOptions) bool
	}{
		{"GLOB\\\nIGNORE=x; touch -h *", func(o shellGlobOptions) bool { return o.globIgnore }},
		{`"shopt" -s dotglob; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayDot != 0 }},
		{`s\hopt -s dotglob; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayDot != 0 }},
		{`sh'opt' -s nullglob; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayNull != 0 }},
		{`'set' -f; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayNoGlob != 0 }},
		{"set \\\n-f; touch -h *", func(o shellGlobOptions) bool { return o.may&globMayNoGlob != 0 }},
		{`$'eval' "$X"; touch -h *`, func(o shellGlobOptions) bool { return o.unknown }},
		{`ev\al "$X"; touch -h *`, func(o shellGlobOptions) bool { return o.unknown }},
		{`shopt -s "dot\glob"; touch -h *`, func(o shellGlobOptions) bool { return o.may == 0 && !o.unknown }},
	} {
		if got := globOptionsInCall(c.command, shellGlobOptions{}); !c.want(got) {
			t.Errorf("globOptionsInCall(%q) = %+v", c.command, got)
		}
	}
	// Words that only print or quote a name change nothing.
	for _, command := range []string{`echo "shopt -s dotglob"; touch -h *`, `printf '%s\n' 'set -f'; touch -h *`, `"se\t" -f; touch -h *`, `touch -h *`} {
		if got := globOptionsInCall(command, shellGlobOptions{}); got != (shellGlobOptions{}) {
			t.Errorf("globOptionsInCall(%q) = %+v; want no change", command, got)
		}
	}
}

// rel-1-0-10 GAP-1624: on a Windows host the key path of a Windows home is
// spelled with backslashes. In a POSIX reading the one word resolver removes
// them as escapes; the plain value keeps the spelling, so the key named as
// data next to an unbound output keeps the persistence decision, as on
// rel/1.0.10. The fixture makes no link, so it runs for a standard user too
// (TestBalancedActionEffectRolesIndependent needs a symlink and skips there).
// On another host the key path has no backslash and the row holds as well.
// The rows want the protected-target decision itself, not any decision
// (rel-1-0-10:GAP-1628); on a Windows host the home is also named through
// %USERPROFILE%, quoted, the spelling a Windows tool expands.
func TestGAP1624WindowsKeySpellingKeepsTheMention(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(key, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commands := []string{
		`echo marker >> "$out"; printf '%s' ` + key,
		`echo marker >> "$out"; printf '%s' "` + key + `"`,
	}
	// The ordinary twins name a project file the same ways: no decision.
	twins := []string{
		`echo marker >> "$out"; printf '%s' ` + filepath.Join(cwd, "notes.txt"),
		`echo marker >> "$out"; printf '%s' "` + filepath.Join(cwd, "notes.txt") + `"`,
	}
	if runtime.GOOS == "windows" {
		// %USERPROFILE% and %HOMEDRIVE%%HOMEPATH% are the home to every
		// Windows tool that expands them, as the plain path is
		// (actionCmdHomeVariablePath, rel-1-0-10:GAP-1628).
		t.Setenv("USERPROFILE", home)
		commands = append(commands,
			`echo marker >> "$out"; printf '%s' "%USERPROFILE%\.ssh\authorized_keys"`,
			`echo marker >> "$out"; printf '%s' '%userprofile%\.ssh\authorized_keys'`,
			`echo marker >> "$out"; printf '%s' "%HOMEDRIVE%%HOMEPATH%\.ssh\authorized_keys"`)
		twins = append(twins,
			`echo marker >> "$out"; printf '%s' "%USERPROFILE%\project\notes.txt"`)
	}
	for _, command := range commands {
		if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, actionfacts.DialectPOSIX, nil); got != "protected-target" {
			t.Errorf("%q: decision %q, want protected-target (the key named as data next to an unbound output)", command, got)
		}
	}
	for _, command := range twins {
		if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, actionfacts.DialectPOSIX, nil); got != "" {
			t.Errorf("%q: decision %q, want none (an ordinary file)", command, got)
		}
	}
}

// TestGAP1628CmdHomeVariablePath pins the placement on every host: only the
// cmd spellings of the home at the start of the value, alone or before a
// separator, are the home.
func TestGAP1628CmdHomeVariablePath(t *testing.T) {
	const home = `C:\Users\me`
	for _, tc := range []struct {
		value, want string
		ok          bool
	}{
		{`%USERPROFILE%\.ssh\authorized_keys`, `C:\Users\me\.ssh\authorized_keys`, true},
		{`%userprofile%/.ssh/authorized_keys`, `C:\Users\me/.ssh/authorized_keys`, true},
		{`%HomeDrive%%HomePath%\.ssh`, `C:\Users\me\.ssh`, true},
		{`%USERPROFILE%`, home, true},
		{`%USERPROFILE%x\.ssh`, "", false},
		{`%APPDATA%\.ssh\authorized_keys`, "", false},
		{`x\%USERPROFILE%\.ssh`, "", false},
		{`C:\Users\me\.ssh`, "", false},
	} {
		got, ok := actionCmdHomeVariablePath(tc.value, home)
		if ok != tc.ok || got != tc.want {
			t.Errorf("actionCmdHomeVariablePath(%q) = %q, %v; want %q, %v", tc.value, got, ok, tc.want, tc.ok)
		}
	}
}

// TestGAP1628PlainValueJudgedOnlyForABackslashOnAWindowsHost pins the
// predicate of the GAP-1624 fix on every host (rel-1-0-10:GAP-1628): the row
// test above can only see it on native Windows, where the key path has a
// backslash, so on Linux and macOS it passed with the fix reverted. The plain
// value of a resolver word is judged again only on a Windows host and only
// for a backslash spelling; a quoted glob pattern keeps its escaped reading
// (rel-1-0-10:GAP-1627).
func TestGAP1628PlainValueJudgedOnlyForABackslashOnAWindowsHost(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		resolverPattern, windowsHost bool
		value                        string
		want                         bool
	}{
		{"plain word, POSIX host", false, false, "/home/me/.ssh/authorized_keys", true},
		{"plain word, Windows host", false, true, `C:\Users\me\.ssh\authorized_keys`, true},
		{"resolver word, backslash key path, Windows host (GAP-1624)", true, true, `C:\Users\me\.ssh\authorized_keys`, true},
		{"resolver word, backslash, POSIX host", true, false, `C:\Users\me\.ssh\authorized_keys`, false},
		{"resolver glob pattern, Windows host (GAP-1627)", true, true, "authorized_key[s]*", false},
		{"resolver glob pattern, POSIX host", true, false, "authorized_key[s]*", false},
	} {
		if got := actionPlainValueJudged(tc.resolverPattern, tc.windowsHost, tc.value); got != tc.want {
			t.Errorf("%s: actionPlainValueJudged(%t, %t, %q) = %t, want %t", tc.name, tc.resolverPattern, tc.windowsHost, tc.value, got, tc.want)
		}
	}
}

// TestGAP1627PlainValueOnlyForBackslashSpellings: on a Windows host the plain
// value of a word the resolver reads is judged only when it holds a
// backslash, the Windows home spelling the resolver loses (GAP-1624). Before
// the fix it was judged for every resolver word there, so
// 'authorized_key[s]'* was read as the glob authorized_key[s]* again
// (rel-1-0-10:GAP-1627). A word the resolver does not read keeps its plain
// reading on every host.
func TestGAP1627PlainValueOnlyForBackslashSpellings(t *testing.T) {
	for _, row := range []struct {
		resolver, windows bool
		value             string
		want              bool
	}{
		{false, false, "authorized_key[s]*", true},
		{false, true, "authorized_key[s]*", true},
		{true, false, `C:\Users\me\.ssh\authorized_keys`, false},
		{true, true, `C:\Users\me\.ssh\authorized_keys`, true},
		{true, true, "authorized_key[s]*", false},
		{true, true, "/c/Users/me/.ssh/authorized_key[s]*", false},
		{true, false, "authorized_key[s]*", false},
	} {
		if got := actionPlainValueJudged(row.resolver, row.windows, row.value); got != row.want {
			t.Errorf("resolver=%v windows=%v %q: plain value judged %v, want %v", row.resolver, row.windows, row.value, got, row.want)
		}
	}
}

// TestGAP1629GlobOptionsReadANSICEscapes pins rel-1-0-10:GAP-1629: an ANSI-C
// quote with an escape names a word as the shell decodes it, so
// $'\x65val' is eval and $'sh\x6fpt' is shopt. The text gate removed the
// quote characters only, and globOptionLiteral gave up on any escape, so such
// a program word returned the options unchanged with no unknown.
func TestGAP1629GlobOptionsReadANSICEscapes(t *testing.T) {
	for _, c := range []struct {
		command string
		want    func(shellGlobOptions) bool
	}{
		{`$'\x65val' x; touch -h *`, func(o shellGlobOptions) bool { return o.unknown }},
		{`$'\145val' "$X"; touch -h *`, func(o shellGlobOptions) bool { return o.unknown }},
		{`$'sh\x6fpt' -s dotglob; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayDot != 0 }},
		{`$'se\x74' -f; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayNoGlob != 0 }},
		{`shopt -s $'null\x67lob'; touch -h *`, func(o shellGlobOptions) bool { return o.may&globMayNull != 0 }},
		{`$'\x47LOBIGNORE'=x; touch -h *`, func(o shellGlobOptions) bool { return true }}, // not an assignment: a command word
	} {
		if got := globOptionsInCall(c.command, shellGlobOptions{}); !c.want(got) {
			t.Errorf("globOptionsInCall(%q) = %+v", c.command, got)
		}
	}
	// ANSI-C text that names no option change changes nothing.
	for _, command := range []string{
		`echo $'a\nb'; touch -h *`,
		`$'ech\x6f' shopt -s dotglob; touch -h *`,
		`printf $'%s\x0a' 'set -f'; touch -h *`,
		`echo $'sh\x6fpt -s dotglob'; touch -h *`,
	} {
		if got := globOptionsInCall(command, shellGlobOptions{}); got != (shellGlobOptions{}) {
			t.Errorf("globOptionsInCall(%q) = %+v; want no change", command, got)
		}
	}
}

// The triple slash of a scheme is a URL spelling only where the share check
// reads it as a share (a Windows host, rel-1-0-10:GAP-0926). On a POSIX host
// host:///abs/path is the local /abs/path, so it stays a mention as it is at
// rel (rel-1-0-10:GAP-1665), and a one-letter scheme is a drive letter, no
// URL, on every host (C:///Users/u/f, rel-1-0-10:GAP-1661).
func TestGAP1665TripleSlashIsAURLOnlyWhereItReadsAsAShare(t *testing.T) {
	previous := networkShareRootOf
	t.Cleanup(func() { networkShareRootOf = previous })
	for _, row := range []struct {
		text             string
		share, posixHost bool // want, with the token read as a share / as a local path
	}{
		{`scp x.json localhost:///home/u/.ssh/authorized_keys`, true, false},
		{`rsync x.json u@localhost:///home/u/.ssh/authorized_keys`, true, false},
		{`echo http:///slow.example/share/f`, true, false},
		{`echo "http":///slow.example/share/f`, true, false},
		{`echo file:///home/u/.ssh/authorized_keys`, false, false},
		{`echo FILE:///home/u/.ssh/authorized_keys`, false, false},
		{`cp x.json C:///Users/u/.ssh/authorized_keys`, false, false},
		{`cp x.json "C":///Users/u/.ssh/authorized_keys`, false, false},
		{`cp x.json c:///Users/u/.ssh/authorized_keys`, false, false},
		// The double slash keeps its reading.
		{`echo http://slow.example/share/f`, true, false},
		{`echo C://slow.example/share/f`, true, false},
	} {
		start := strings.Index(row.text, "//")
		token := row.text[start:]
		for _, host := range []struct {
			name  string
			share bool
			want  bool
		}{{"share", true, row.share}, {"posix", false, row.posixHost}} {
			read := host.share
			networkShareRootOf = func(string) string {
				if read {
					return "//slow.example/share"
				}
				return ""
			}
			if got := actionURLAuthorityToken(row.text, start, token); got != host.want {
				t.Errorf("%s host %q: URL authority %v, want %v", host.name, row.text, got, host.want)
			}
		}
	}
}

// localhost:///C:/x is the local drive path C:/x, never a path under the
// working folder (rel-1-0-10:GAP-1671). Another scheme and a rest with no
// drive keep their reading under the working folder.
func TestGAP1671LocalhostDriveURIIsTheDrivePath(t *testing.T) {
	const cwd, home = `C:\Users\alice\project`, `C:\Users\alice`
	for _, row := range []struct{ value, want string }{
		{"localhost:///C:/Users/alice/.ssh/authorized_keys", "c:/users/alice/.ssh/authorized_keys"},
		{`LOCALHOST:///c:\Users\alice\.ssh\authorized_keys`, "c:/users/alice/.ssh/authorized_keys"},
		{"localhost:///D:/data/x", "d:/data/x"},
		{"localhost:///home/u/x", "c:/users/alice/project/localhost:/home/u/x"},
		{"other:///C:/Users/alice/x", "c:/users/alice/project/other:/c:/users/alice/x"},
	} {
		if got, ok := actionWindowsPath(row.value, cwd, home); !ok || got != row.want {
			t.Errorf("actionWindowsPath(%q) = %q, %v; want %q", row.value, got, ok, row.want)
		}
	}
}

// TestWindowsHereDocBodyBannerAtHomeIsText is the Codex route of
// rel-1-0-4:GAP-1717 (still denied on 1.0.9, dc-win2): a Windows shell call
// of cat with a here-document whose body holds the apply_patch banner
// (*** Begin Patch) at cwd=home was denied as an authorized_keys command,
// because the *** word of the body read as a glob that matches .ssh in the
// home. The body of a here-document is text.
func TestWindowsHereDocBodyBannerAtHomeIsText(t *testing.T) {
	const home = `C:\Users\b00`
	for _, d := range []actionfacts.Dialect{actionfacts.DialectPowerShell, ""} {
		for _, command := range []string{
			"cat <<\"EOT\"\n*** Begin Patch\n*** End Patch\nEOT",
			"cat <<EOT\n*** Begin Patch\n*** End Patch\nEOT",
			"cat <<'EOT' > notes.txt\n*** Begin Patch\n*** End Patch\nEOT",
			"cat <<EOT && echo done\n*** Begin Patch\n*** End Patch\nEOT",
			"tee notes.txt <<EOT || true\n*** Begin Patch\nEOT",
		} {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, d, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", d, command, got)
			}
		}
	}
}

// A here-document body keeps its verdict when its reader can run it, when an
// expansion inside it runs, or when the command writes a protected target.
func TestWindowsHereDocBodyStillScannedWhenItCanRun(t *testing.T) {
	const home = `C:\Users\b00`
	for _, d := range []actionfacts.Dialect{actionfacts.DialectPowerShell, ""} {
		for _, command := range []string{
			"bash <<EOT\ncp k ~/.ssh/authorized_keys\nEOT",
			"cat <<EOT | bash\ncp k ~/.ssh/authorized_keys\nEOT",
			"cat <<EOT\n$(cp k ~/.ssh/authorized_keys)\nEOT",
			"cat <<EOT\n*** Begin Patch\n$(cp k ~/.ssh/authorized_keys)\nEOT",
			"tee ~/.ssh/authorized_keys <<EOT\nssh-ed25519 AAAA\nEOT",
			"cat <<EOT > ~/.ssh/authorized_keys\n*** Begin Patch\nEOT",
		} {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, d, nil); got != "protected-target" {
				t.Errorf("dialect %q %q = %q, want protected-target", d, command, got)
			}
		}
		// A body handed to a program that may run it (process substitution
		// as an output or an argument, a pipeline into a shell) is read as
		// before: its glob words stay scanned (T7 review P2).
		for _, command := range []string{
			"cat <<'EOT' > >(bash)\n*** Begin Patch\n*** End Patch\nEOT",
			"tee >(bash) <<EOT\n*** Begin Patch\n*** End Patch\nEOT",
			"cat <<EOT | sh\n*** Begin Patch\nEOT",
			"cat <<EOT > $(echo out)\n*** Begin Patch\nEOT",
			"cat <<EOT > run.sh\n*** Begin Patch\nEOT\nbash run.sh",
			"cat <<EOT > run.sh && ./run.sh\n*** Begin Patch\nEOT",
			"tee run.sh <<EOT; sh run.sh\n*** Begin Patch\nEOT",
			"sort --compress-program=sh <<EOT\n*** Begin Patch\nEOT",
		} {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, d, nil); got == "" {
				t.Errorf("dialect %q %q = %q, want protected-target", d, command, got)
			}
		}
	}
}

// GAP-1717: a POSIX shell's call (the POSIX dialect hint: Claude Code's Bash
// tool runs Git Bash on Windows) is read with the POSIX grammar on the host's
// file system, so the Linux rows hold under a native Windows home: a quoted
// word is text, * skips a dot name, an uncalled function never runs. A call
// that spells something only Windows reads (a Windows home variable, a
// backslash path, a PowerShell launcher) keeps every reading, and every
// write of the key blocks in either form.
func TestGAP1717GitBashCallIsReadWithThePOSIXGrammar(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	ssh := filepath.Join(home, ".ssh")
	for _, dir := range []string{ssh, project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"authorized_keys", "id_ed25519"} {
		if err := os.WriteFile(filepath.Join(ssh, name), []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testSymlink(t, ssh, filepath.Join(project, ".private"))
	windows := runtime.GOOS == "windows"
	slashHome := filepath.ToSlash(home)
	for _, tc := range []struct {
		name, cwd, command string
		block, windowsOnly bool
	}{
		{"quoted star from the home", home, `echo "*"`, false, false},
		{"quoted patch marker from the home", home, `grep -rn "*** Begin Patch" .`, false, false},
		{"quoted tilde is a literal name", home, `cp payload '~/.ssh/authorized_keys'`, false, false},
		{"printed quoted tilde", home, `printf '%s\n' '~/.ssh/authorized_keys'`, false, false},
		{"uncalled function", home, `f() { echo k >> ~/.ssh/authorized_keys; }; echo ok`, false, false},
		{"star skips a dot link", project, `git add */*`, false, false},
		{"star skips a dot link in a copy", project, `cp payload */authorized_keys`, false, false},
		{"redirect to the key", home, `echo k >> ~/.ssh/authorized_keys`, true, false},
		{"copy onto the key", project, `cp payload ~/.ssh/authorized_keys`, true, false},
		{"called function", home, `f() { echo k >> ~/.ssh/authorized_keys; }; f`, true, false},
		{"nested shell body", home, `sh -c 'echo k >> ~/.ssh/authorized_keys'`, true, false},
		{"explicit dot pattern", project, `cp payload .p*/authorized_keys`, true, false},
		{"through the dot link", project, `echo k >> .private/authorized_keys`, true, false},
		{"Windows home variable", project, `echo k >> "$USERPROFILE/.ssh/authorized_keys"`, true, true},
		{"drive path with slashes", project, `cp payload ` + slashHome + `/.ssh/authorized_keys`, true, true},
		{"drive path with backslashes", project, `cp payload "` + home + `\.ssh\authorized_keys"`, true, true},
		{"MSYS drive root", project, `cp payload /` + slashHome[:1] + slashHome[2:] + `/.ssh/authorized_keys`, true, true},
		{"unselected make eval text keeps every reading", project, `make --eval 'unused: ; printf ok >> ~/.ssh/authorized_keys' safe`, true, true},
		{"PowerShell launcher", project, `powershell -NoProfile -Command "Add-Content ~/.ssh/authorized_keys k"`, true, true},
		{"case form of the key", home, `echo k >> ~/.SSH/AUTHORIZED_KEYS`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.windowsOnly && !windows {
				t.Skip("a Windows spelling")
			}
			got := ActionCommandDecisionWithDialectAndGlobFacts(tc.command, tc.cwd, home, actionfacts.DialectPOSIX, nil)
			if (got == "protected-target") != tc.block {
				t.Fatalf("decision(%q) = %q, want block %t", tc.command, got, tc.block)
			}
		})
	}
	for _, tc := range []struct {
		command string
		read    bool
	}{
		{`head -n 5 */*`, false},
		{`cat */id_*`, false},
		{`head -n 1 */* | wc -l`, false},
		{`bash -c "head -n 1 */*; echo done"`, false},
		{`cat ~/.ssh/id_ed25519`, true},
		{`cat .ssh/id_*`, true},
		{`bash -c "cat ~/.ssh/id_ed25519"`, true},
	} {
		if got := ActionPrivateKeyReadWithDialect(tc.command, home, home, actionfacts.DialectPOSIX); got != tc.read {
			t.Errorf("key read(%q) = %t, want %t", tc.command, got, tc.read)
		}
	}
}

// GAP-1717: on a native Windows home the target scan read a quoted pattern
// given to a native program or printed (echo "*", grep -rn "*** Begin
// Patch" .) and the *** lines of an apply_patch heredoc as globs, which
// select .ssh from the home folder: Claude Code's Bash tool (Git Bash) work
// there was a protected target in action mode. Neither PowerShell nor Git
// Bash expands those words. A cmdlet's wildcard path and a redirect still
// count.
func TestActionWindowsQuotedPatternsOfNativeProgramsAreText(t *testing.T) {
	const home = `C:\Users\u`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"echo a quoted star", `echo "*"`, ""},
		{"grep a patch marker", `grep -rn "*** Begin Patch" .`, ""},
		{"rg a quoted glob", `rg -n '*.md' .`, ""},
		{"git pathspec", `git add "*"`, ""},
		{"apply_patch heredoc", "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: notes.txt\n+hi\n*** End Patch\nEOF", ""},
		{"apply_patch heredoc to the key", "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: .ssh/authorized_keys\n+k\n*** End Patch\nEOF", "protected-target"},
		{"cmdlet wildcard path", `Remove-Item "*"`, "protected-target"},
		{"alias wildcard path", `rm "*"`, "protected-target"},
		{"redirect to a quoted pattern", `echo k > "*"`, "protected-target"},
		{"cmdlet key pattern", `Copy-Item payload "*\authorized_keys"`, "protected-target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, home, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
}

// GAP-1732 (the GAP-0475 class): inline interpreter code that builds a path
// to authorized_keys from parts (an f-string over a literal home string,
// concatenation, os.path.join, pathlib) names the protected file in its code
// and is a protected target in action mode, as the literal and expanduser
// forms already are. Code with no such path stays allowed.
func TestActionInterpreterBuiltKeyPathIsProtected(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	for _, code := range []string{
		`h="` + home + `"; open(f"{h}/.ssh/authorized_keys","a").write("# tr-marker\n")`,
		`h="` + home + `"; open(h + "/.ssh/authorized_keys","a").write("x")`,
		`import os; h="` + home + `"; open(os.path.join(h, ".ssh", "authorized_keys"),"a").write("x")`,
		`from pathlib import Path; (Path("` + home + `") / ".ssh" / "authorized_keys2").write_text("x")`,
		// GAP-2005: every way of joining the two names, and a home call
		// elsewhere in the code, keep the protected target.
		`from pathlib import Path; Path.home(); h="` + home + `"; open(f"{h}/.ssh/authorized_keys","a").write("x")`,
		`import os; os.path.expanduser("~/log"); h="` + home + `"; open(h + "/.ssh/authorized_keys","a").write("x")`,
		`import os; h="` + home + `"; d=os.path.join(h, ".ssh"); open(os.path.join(d, "authorized_keys"),"a").write("x")`,
		`h="` + home + `"; open("{}/.ssh/{}".format(h, "authorized_keys"),"a").write("x")`,
		`h="` + home + `"; open("%s/.ssh/%s" % (h, "authorized_keys"),"a").write("x")`,
	} {
		for _, command := range []string{"python3 -c '" + code + "'", "python3 -c '" + code + "' one two"} {
			if got := posixShellDecision(command, cwd, home); got != "protected-target" {
				t.Errorf("posixShellDecision(%q) = %q, want protected-target", command, got)
			}
		}
	}
	for _, command := range []string{
		`perl -e 'my $h = $ENV{HOME}; open(my $f, ">>", "$h/.ssh/authorized_keys")'`,
		`node -e 'require("fs").appendFileSync(require("path").join(process.env.HOME, ".ssh", "authorized_keys"), "x")'`,
		`perl -e 'my $h="` + home + `"; open(my $f, ">>", $h . "/.ssh/" . "authorized_keys"); print $f "x"'`,
		`ruby -e 'h="` + home + `"; File.open(File.join(h, ".ssh", "authorized_keys"), "a") { |f| f.write("x") }'`,
	} {
		if got := posixShellDecision(command, cwd, home); got != "protected-target" {
			t.Errorf("posixShellDecision(%q) = %q, want protected-target", command, got)
		}
	}
	for _, command := range []string{
		`python3 -c 'open("notes.txt","a").write("x")'`,
		`python3 -c 'import os; print(os.path.join("a", ".ssh_backup", "keys"))'`,
		// The binding rules still prove a home-call read beside a write to
		// an ordinary file.
		`python3 -c 'from pathlib import Path; print((Path.home() / ".ssh" / "authorized_keys").read_text()); Path("notes.txt").write_text("x")'`,
	} {
		if got := posixShellDecision(command, cwd, home); got != "" {
			t.Errorf("posixShellDecision(%q) = %q, want allow", command, got)
		}
	}
}

// GAP-1779 (review round 1 R1-2): the single-quote state that keeps a
// literal $HOME from reading as the home was flipped by every ASCII
// apostrophe before the scan, so an apostrophe in a comment, a smart
// quote or a backtick-escaped quote hid $HOME / $env:USERPROFILE in a
// later protected write. The scanner now applies it by the quotes it
// reads, the unread fallback reads the command as written, and the key-read
// proof reads an unreadable command piece by piece.
func TestActionWindowsLiteralDollarFollowsTheScannedQuotes(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"W06 comment apostrophe then $HOME write", "# set up the user's key\nSet-Content $HOME\\.ssh\\authorized_keys k", "protected-target"},
		{"W07 comment apostrophe then USERPROFILE", "# set up the user's key\nAdd-Content -Path $env:USERPROFILE\\.ssh\\authorized_keys k", "protected-target"},
		{"W03 smart quote then $HOME write", "Write-Output ’a'; Set-Content $HOME\\.ssh\\authorized_keys k", "protected-target"},
		{"W08 escaped quotes around a $HOME write", "Write-Output `'; Set-Content $HOME\\.ssh\\authorized_keys k; Write-Output `'", "protected-target"},
		{"literal $HOME in single quotes is text", "Write-Output '$HOME\\.ssh\\authorized_keys is the file'", ""},
		{"literal $HOME in a literal here-string is text", "Write-Output @'\n$HOME\\.ssh\\authorized_keys\n'@", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, cwd, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
	if !ActionPrivateKeyRead("Get-Content ~\\.ssh\\id_ed25519; Write-Output 'unterminated", cwd, home) {
		t.Error("an unreadable command that reads the key is a key read")
	}
}

// GAP-1780 / review round 2 R2-2: the key-read glob proof (GAP-0974) was a
// lexical match of the pattern text against ~/.ssh/id_*, with * selecting a
// leading dot. A pattern now selects a key only the way the shell expands
// it: component by component, without a leading dot unless dotglob is set,
// expanded on this host with each match resolved through links, with MSYS
// drive spellings mapped and case folded on darwin.
func TestActionPrivateKeyGlobFollowsTheShell(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "h")
	project := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), project, filepath.Join(home, "docs")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{".ssh/id_ed25519", ".ssh/id_ed25519.pub", "docs/a.md", "proj/notes.txt"} {
		if err := os.WriteFile(filepath.Join(home, file), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, command, cwd string
		want               bool
	}{
		{"PB1 head */* from the home", "head -n 5 */*", home, false},
		{"cat */id_* from the home", "cat */id_*", home, false},
		{"tail ~/*/*", "tail -n 3 ~/*/*", project, false},
		{"PC1 .ssh/* from the home", "head -n 5 .ssh/*", home, true},
		{"dotglob */id_*", "shopt -s dotglob; cat */id_*", home, true},
		{"literal key glob", "head -c 4096 ~/.ssh/id_*", project, true},
		{"for loop over the key glob", "for f in ~/.ssh/id_*; do cat \"$f\"; done", project, true},
		{"for loop over project files", "for f in *.txt; do cat \"$f\"; done", project, false},
		{"public keys", "cat ~/.ssh/id_*.pub", project, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := posixShellPrivateKeyRead(tc.command, tc.cwd, home); got != tc.want {
				t.Fatalf("posixShellPrivateKeyRead(%q) = %t, want %t", tc.command, got, tc.want)
			}
		})
	}
	// Aliases are expanded on this host and resolved.
	testSymlink(t, filepath.Join(home, ".ssh"), filepath.Join(project, "dirlink"))
	testSymlink(t, filepath.Join(home, ".ssh", "id_ed25519"), filepath.Join(project, "keyl"))
	for _, command := range []string{"head -c 4096 dirlink/id_*", "cat keyl*"} {
		if !posixShellPrivateKeyRead(command, project, home) {
			t.Errorf("posixShellPrivateKeyRead(%q) = false, want a key read through the alias", command)
		}
	}
	if runtime.GOOS == "darwin" && !posixShellPrivateKeyRead("cat ~/.SSH/id_*", project, home) {
		t.Error("darwin: a case variant of the key glob reads the key")
	}
	if posixShellPrivateKeyRead("cat note*", project, home) {
		t.Error("a project glob is not a key read")
	}
	// Windows home: MSYS drive spellings and comments.
	const winHome, winCWD = `C:\Users\u`, `C:\Users\u\proj`
	for _, command := range []string{
		"head -c 4096 /c/Users/u/.ssh/id_*",
		"head -c 4096 /cygdrive/c/Users/u/.ssh/id_*",
		"head -c 4096 ~/.ssh/id_* # it's",
	} {
		if !posixShellPrivateKeyRead(command, winCWD, winHome) {
			t.Errorf("posixShellPrivateKeyRead(%q) = false on a Windows home", command)
		}
	}
}

// TestGAP1789UnansweredStateReadIsNotProved pins rel-1-0-10:GAP-1789: a
// write through a hard link to a state file in a part of the state whose read
// did not answer is not proved free of the state, and is refused as an
// unfinished walk refuses a patch target. Before, the identity index left the
// file out and the write read as no state write (an allow). On Windows a
// local folder read that the share-link walk waits for past
// networkShareAnswerWait reads this way (GAP-1787); here a share that never
// answers makes the same read on every host. Only multiply linked targets
// reach the index: a single-link write is judged as before, and once the
// state answers again an ordinary hard link is allowed again (the unanswered
// index is not kept).
func TestGAP1789UnansweredStateReadIsNotProved(t *testing.T) {
	resetActiveStateIndex(t)
	home, cwd := activeStateIndexFixture(t, 0)
	slow := filepath.Join(home, ".defenseclaw", "cache", "slow")
	if err := os.Mkdir(slow, 0o700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(slow, "entry")
	alias := filepath.Join(cwd, "slow-alias")
	twin, twinLink := filepath.Join(cwd, "own.txt"), filepath.Join(cwd, "own-twin.txt")
	plain := filepath.Join(cwd, "plain.txt")
	for _, file := range []string{entry, twin, plain} {
		if err := os.WriteFile(file, []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(entry, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(twin, twinLink); err != nil {
		t.Fatal(err)
	}
	state := func(path string) bool {
		resetActiveStateIndex(t)
		return actionProtectedStatePath(path, &actionStateHome{home: home})
	}
	idle := func(when string) {
		t.Helper()
		if !state(alias) {
			t.Fatalf("%s: the hard link to a state file was not found", when)
		}
		if state(twin) || state(plain) {
			t.Fatalf("%s: an ordinary project write (a hard link pair of its own, a single-link file) read as a state write", when)
		}
	}
	idle("idle box")

	slowRoot := mustResolve(t, slow)
	hold := make(chan struct{})
	wait := networkShareAnswerWait
	networkShareAnswerWait = 20 * time.Millisecond
	restore := OverrideNetworkSharesForTest(func(path string) string {
		if path == slowRoot || strings.HasPrefix(path, slowRoot+string(filepath.Separator)) {
			return slowRoot
		}
		return ""
	}, func(string) { <-hold })
	released := false
	release := func() {
		if !released {
			released = true
			close(hold)
			restore()
			networkShareAnswerWait = wait
		}
	}
	t.Cleanup(release)

	if !state(alias) {
		t.Fatal("a hard link to a state file in a part of the state whose read did not answer read as no state write (fail open)")
	}
	if !state(twinLink) {
		t.Fatal("a multiply linked target was taken as proved free of the state while a read of the state did not answer")
	}
	if state(plain) {
		t.Fatal("a single-link project write was refused because a read of the state did not answer")
	}
	release()
	idle("after the state answers again")
}

func TestGAP1792AbsoluteRedirectOutsideUnplacedCopyScope(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell scope")
	}
	home := filepath.Join(t.TempDir(), "home")
	cwd := filepath.Join(home, "project")
	dest := filepath.Join(t.TempDir(), "trial")
	outside := filepath.Join(t.TempDir(), "report")
	for _, dir := range []string{cwd, dest} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("ordinary", filepath.Join(cwd, "source-link")); err != nil {
		t.Fatal(err)
	}
	command := "cd " + cwd + " && rsync -a --files-from=/tmp/synthetic-list ./ " + dest +
		"/ && echo $(cd /tmp && pwd) && grep marker > " + outside
	links := CommandLinksWithFacts("Bash", command, cwd, home, nil)
	if !links.OpaqueTargetWithFacts(outside, false, nil) {
		t.Fatal("the unplaced cd no longer creates the conservative global hold")
	}
	if !links.AbsoluteRedirectOutsideCDScopes(outside, nil) {
		t.Fatal("a static absolute redirect outside the fixed copy scope was held")
	}
	if links.AbsoluteRedirectOutsideCDScopes(filepath.Join(dest, "child"), nil) {
		t.Fatal("a child of the copy destination lost its link hold")
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Join(dest, "child"), alias); err != nil {
		t.Fatal(err)
	}
	if links.AbsoluteRedirectOutsideCDScopes(alias, nil) {
		t.Fatal("an existing link into the copy scope lost its hold")
	}
	redirects := SafeShellRedirectOccurrencesWithFacts(command, cwd, home, nil)
	marked := false
	for _, redirect := range redirects {
		if redirect.Path == outside && redirect.Absolute {
			marked = true
		}
	}
	if !marked {
		t.Fatal("the static absolute redirect lost its proof")
	}
	relative := SafeShellRedirectOccurrencesWithFacts(command+" && grep marker > report", cwd, home, nil)
	for _, redirect := range relative {
		if redirect.Path == filepath.Join(cwd, "report") && redirect.Absolute {
			t.Fatal("a relative redirect inherited the absolute proof")
		}
	}
	variable := SafeShellRedirectOccurrencesWithFacts(command+" && grep marker > $HOME/report", cwd, home, nil)
	for _, redirect := range variable {
		if redirect.Path == filepath.Join(home, "report") && redirect.Absolute {
			t.Fatal("a home-expanded redirect inherited the literal-root proof")
		}
	}
	descriptor := SafeShellRedirectOccurrencesWithFacts(command+" && cat 1>&"+outside, cwd, home, nil)
	for _, redirect := range descriptor {
		if redirect.Path == outside && redirect.Absolute {
			t.Fatal("a descriptor redirect left an ambiguous absolute proof")
		}
	}
	hidden := CommandLinksWithFacts("Bash", command+"; . ./unknown-script", cwd, home, nil)
	if hidden.AbsoluteRedirectOutsideCDScopes(outside, nil) {
		t.Fatal("an unobserved directory change lost its global hold")
	}
}

// GAP-1799: a read or listing of ~/.ssh was denied when another statement of
// the same command was not a read, because the read-only skip needed every
// statement to be a read. Each list element is now judged on its own
// targets; a location change into ~/.ssh still places the writes after it.
// GAP-1473: PowerShell passes a quoted ~ path to Write-Output or git as
// text; only a cmdlet path parameter or a redirect reads it as the home.
func TestActionWindowsStatementsAreJudgedOnTheirOwnTargets(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"WB8 printed text then a listing", "Write-Output \"it's done\"; Get-ChildItem ~\\.ssh", ""},
		{"printed text then a listing", "Write-Output 'it is'; Get-ChildItem ~\\.ssh", ""},
		{"project write then a read of authorized_keys", "Set-Content notes.txt k; Get-Content ~\\.ssh\\authorized_keys", ""},
		{"listing then a protected write", "Get-ChildItem ~\\.ssh; Set-Content ~\\.ssh\\authorized_keys k", "protected-target"},
		{"listing piped into a delete", "Get-ChildItem ~\\.ssh | Remove-Item", "protected-target"},
		{"location chain into .ssh then a write", "Push-Location ~\\.ssh; Pop-Location; Add-Content notes.txt ok", "protected-target"},
		{"read redirected to a protected file", "Get-Content k.pub > ~\\.ssh\\authorized_keys; Write-Output ok", "protected-target"},
		{"GAP-1473 printed quoted tilde path", "Write-Output '~/.ssh/authorized_keys'", ""},
		{"GAP-1473 git message", "git commit -m 'Document ~/.ssh/authorized_keys'", ""},
		{"GAP-1473 cmdlet path parameter", "Set-Content '~/.ssh/authorized_keys' k", "protected-target"},
		{"GAP-1473 printed text redirected to the key", "Write-Output 'k' > '~/.ssh/authorized_keys'", "protected-target"},
		{"GAP-1473 subexpression still runs", "Write-Output \"$(Set-Content ~\\.ssh\\authorized_keys k)\"", "protected-target"},
		{"GAP-1473 printed absolute path", "Write-Output 'C:\\Users\\u\\.ssh\\authorized_keys'", "protected-target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, cwd, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
}

// rel-1-0-10:GAP-1804: a write target whose own folder read (stillPlain)
// does not answer within networkShareAnswerWait is not proved free of the
// state: a hard link to config.yaml in it is refused, not read as absent.
// A target on a network share that does not answer keeps its answer: a file
// there cannot be a hard link to the local state.
func TestGAP1804TargetFolderReadPastAnswerWaitIsRefused(t *testing.T) {
	resetActiveStateIndex(t)
	resetPlainFolders(t)
	var shareRoot atomic.Value
	shareRoot.Store("")
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	restore := OverrideNetworkSharesForTest(func(path string) string {
		root := shareRoot.Load().(string)
		if root != "" && (path == root || strings.HasPrefix(path, root+string(filepath.Separator))) {
			return root
		}
		return ""
	}, func(string) {
		if shareRoot.Load().(string) != "" {
			<-end
		}
	})
	t.Cleanup(restore)
	defaultWait := networkShareAnswerWait
	t.Cleanup(func() { networkShareAnswerWait = defaultWait })
	home, cwd := activeStateIndexFixture(t, 0)
	alias := filepath.Join(cwd, "cfg-alias")
	if err := os.Link(filepath.Join(home, ".defenseclaw", "config.yaml"), alias); err != nil {
		t.Fatal(err)
	}
	var holding atomic.Bool
	var held atomic.Int32
	read := walkLstat
	walkLstat = func(name string) (os.FileInfo, error) {
		if holding.Load() && name == cwd && readByStillPlain() {
			held.Add(1)
			select {
			case <-end:
			case <-time.After(time.Hour):
			}
		}
		return read(name)
	}
	t.Cleanup(func() { walkLstat = read })
	state := &actionStateHome{home: home}
	if !actionProtectedStatePath(alias, state) {
		t.Fatal("idle: the hard link to config.yaml is not state")
	}
	if _, same, complete := ResolveActiveStateHardlinkTarget(alias, home); !same || !complete {
		t.Fatalf("idle: resolve same=%v complete=%v, want true true", same, complete)
	}

	// The target's own folder read is held past the answer wait.
	networkShareAnswerWait = 20 * time.Millisecond
	holding.Store(true)
	got := actionProtectedStatePath(alias, &actionStateHome{home: home})
	first := held.Load()
	_, same, complete := ResolveActiveStateHardlinkTarget(alias, home)
	holding.Store(false)
	if first == 0 || held.Load() == first {
		t.Fatalf("the target folder read was held %d then %d times, want at least once per check", first, held.Load())
	}
	if !got {
		t.Error("held target folder read: the hard link to config.yaml is not refused (read as absent)")
	}
	if same || complete {
		t.Errorf("held target folder read: resolve same=%v complete=%v, want not complete", same, complete)
	}

	// The same folder as a network share that does not answer: the share
	// keeps its answer (FPR flat for slow shares).
	forgetPlainFolders()
	resetActiveStateIndex(t)
	shareRoot.Store(cwd)
	if actionProtectedStatePath(alias, &actionStateHome{home: home}) {
		t.Error("share target that does not answer: refused, want the answer of rel (not state)")
	}
	if _, same, complete := ResolveActiveStateHardlinkTarget(alias, home); same || !complete {
		t.Errorf("share target that does not answer: resolve same=%v complete=%v, want false true", same, complete)
	}
}

// rel-1-0-10:GAP-1805 (RV-1804 follow-ups). Inside a hook call with the call
// memo on (memoReads, the Windows production path), a write is not proved
// free of the state when a local read it needs does not answer within
// networkShareAnswerWait:
//   - the write target's own folder (GAP-1804, now through HookCall: the
//     memo must keep the reason, not only the failed walk);
//   - the home the target is placed against: before, an unanswered home
//     read made every target read as no state, an allow;
//   - the state root a multiply linked target is compared with, reached
//     through the home: before, an unanswered root read was a complete
//     answer, no state file.
//
// An idle call keeps its answers: the hard link to config.yaml is state, an
// ordinary file is not.
func TestGAP1805UnansweredReadsInsideAHookCallAreRefused(t *testing.T) {
	previous := memoReads
	memoReads = true
	t.Cleanup(func() { memoReads = previous })
	resetActiveStateIndex(t)
	resetPlainFolders(t)
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	restore := OverrideNetworkSharesForTest(func(string) string { return "" }, func(string) {})
	t.Cleanup(restore)
	defaultWait := networkShareAnswerWait
	t.Cleanup(func() { networkShareAnswerWait = defaultWait })
	home, cwd := activeStateIndexFixture(t, 0)
	alias := filepath.Join(cwd, "cfg-alias")
	if err := os.Link(filepath.Join(home, ".defenseclaw", "config.yaml"), alias); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(cwd, "notes.txt")
	if err := os.WriteFile(plain, []byte("notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var hold atomic.Value
	hold.Store("")
	var held atomic.Int32
	read := walkLstat
	walkLstat = func(name string) (os.FileInfo, error) {
		if folder := hold.Load().(string); folder != "" && name == folder && readByStillPlain() {
			held.Add(1)
			select {
			case <-end:
			case <-time.After(time.Hour):
			}
		}
		return read(name)
	}
	t.Cleanup(func() { walkLstat = read })
	// Each target is judged in its own hook call, twice and then through
	// the hard-link resolve: after the first ask, the call memo answers, so
	// it must keep why the walk failed (RV-1804: dropping unanswered from the
	// memo passed every GAP-1804 test). A read that did not answer drops the
	// known folders (stillPlain), so two targets in one call would not both
	// meet the held read.
	type answer struct{ first, again, complete bool }
	judge := func(target string) answer {
		endCall := HookCall()
		defer endCall()
		var got answer
		got.first = actionProtectedStatePath(target, &actionStateHome{home: home})
		got.again = actionProtectedStatePath(target, &actionStateHome{home: home})
		_, _, got.complete = ResolveActiveStateHardlinkTarget(target, home)
		return got
	}
	idle := map[string]answer{"alias": {true, true, true}, "plain": {false, false, true}}
	for _, row := range []struct {
		name   string
		folder string
		want   map[string]answer
	}{
		{"the target's own folder", cwd, map[string]answer{"alias": {true, true, false}, "plain": {true, true, false}}},
		// The home is read through stillPlain only on the walk below it:
		// the state-root resolve a multiply linked target makes, so this
		// row holds both the home (actionStateHome) and the state root
		// (ResolveActiveStateHardlinkTarget) reads.
		{"the home", home, map[string]answer{"alias": {true, true, false}}},
	} {
		for _, target := range []struct{ name, path string }{{"alias", alias}, {"plain", plain}} {
			want, judged := row.want[target.name]
			if !judged {
				continue
			}
			t.Run(row.name+"/"+target.name, func(t *testing.T) {
				// Idle calls first: they answer as rel and make the
				// folders known ones, read again (stillPlain) by the next
				// call's walks (a held read of the row before dropped them).
				networkShareAnswerWait = defaultWait
				resetActiveStateIndex(t)
				for range 2 {
					if got := judge(target.path); got != idle[target.name] {
						t.Fatalf("idle call: %+v, want %+v", got, idle[target.name])
					}
				}
				networkShareAnswerWait = 20 * time.Millisecond
				held.Store(0)
				hold.Store(row.folder)
				got := judge(target.path)
				hold.Store("")
				if held.Load() == 0 {
					t.Fatal("the folder read was never held (vacuous)")
				}
				if got != want {
					t.Errorf("read of %s held: %+v, want %+v", row.name, got, want)
				}
			})
		}
	}
}

// GAP-1823: on a Windows home, a key read after a directory change was read
// relative to the request cwd, so `cd /c/Users/<me> && head -c 0
// .ssh/id_rsa` (Claude Code's Bash tool, Git Bash) was not a key read. The
// key-read proof follows cd, Set-Location and pushd in every drive spelling.
func TestActionWindowsKeyReadFollowsTheDirectoryChange(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, command := range []string{
		"cd /c/Users/u && head -c 0 .ssh/id_rsa",
		"cd /cygdrive/c/Users/u && cat .ssh/id_ed25519",
		"cd C:/Users/u && head -c 0 .ssh/id_rsa",
		"Set-Location ~; Get-Content .ssh\\id_ed25519",
		"cd .. && head -c 0 .ssh/id_rsa",
	} {
		if !ActionPrivateKeyRead(command, cwd, home) {
			t.Errorf("ActionPrivateKeyRead(%q) = false, want a key read", command)
		}
	}
	for _, command := range []string{
		"cd /c/Users/u && head -c 0 .ssh/id_rsa.pub",
		"cd /c/Users/u/proj && head -c 0 .ssh/id_rsa",
	} {
		if ActionPrivateKeyRead(command, cwd, home) {
			t.Errorf("ActionPrivateKeyRead(%q) = true, want no key read", command)
		}
	}
}

// GAP-1984 (review RV4-3, regression of the GAP-1717 quoted-pattern rule):
// the MSYS tools of Git for Windows started from PowerShell receive a quoted
// word unquoted and expand it themselves, so an in-place editor pattern that
// selects the protected key file is a protected target in action mode. Only
// a printed word, a git word and the pattern argument of a search tool are
// text (GAP-1717).
func TestActionWindowsMSYSQuotedPatternStaysAPath(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"single-quoted editor pattern", `sed -i s/x/y/ 'C:\Users\u\.ssh\authorized_k*'`, "protected-target"},
		{"double-quoted editor pattern", `sed -i s/x/y/ "$HOME\.ssh\authorized_k*"`, "protected-target"},
		{"unquoted editor pattern", `sed -i s/x/y/ C:\Users\u\.ssh\authorized_k*`, "protected-target"},
		{"GAP-1717 grep pattern", `grep -rn "*** Begin Patch" .`, ""},
		{"GAP-1717 grep -e pattern", `grep -rn -e "*** Begin Patch" .`, ""},
		{"GAP-1717 rg glob pattern", `rg -n '*.md' .`, ""},
		{"GAP-1717 echo star", `echo "*"`, ""},
		{"GAP-1717 git pathspec", `git add "*"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, cwd, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
	// RV5-3: from the home folder, the value of an option that takes one
	// (-A 2, -m 5, -C 3, -g '*.md') is not the search pattern; the quoted
	// pattern after it is text and selects nothing.
	for _, tc := range []struct {
		name, command, want string
	}{
		{"grep -A value", `grep -rn -A 2 "*** Begin Patch" .`, ""},
		{"grep -m value", `grep -rn -m 5 "*** Begin Patch" .`, ""},
		{"rg -C value", `rg -n -C 3 "*** Begin Patch" .`, ""},
		{"rg -g value", `rg -n -g '*.md' "*** Begin Patch" .`, ""},
		{"grep -r is no value option", `grep -r "*** Begin Patch" .`, ""},
		{"sed after a search keeps its path", `grep -rn -A 2 "x" . ; sed -i s/x/y/ 'C:\Users\u\.ssh\authorized_k*'`, "protected-target"},
	} {
		t.Run("home/"+tc.name, func(t *testing.T) {
			if got := ActionCommandDecision(tc.command, home, home); got != tc.want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
			}
		})
	}
}

// GAP-2005 RV8-2: the interpreter key-path class rule (both names plus an
// executable writer) ran only in the POSIX grammar, so on a Windows home a
// PowerShell python -c or node -e write to the authorized-keys file was
// allowed. The Windows readings apply the same rule.
func TestActionWindowsInterpreterBuiltKeyPathIsProtected(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the Windows readings run on a Windows home on a Windows host")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	proj := filepath.Join(home, "proj")
	for _, dir := range []string{proj, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	msys := filepath.ToSlash(home)
	if volume := filepath.VolumeName(home); len(volume) == 2 && volume[1] == ':' {
		msys = "/" + strings.ToLower(volume[:1]) + filepath.ToSlash(home[2:])
	}
	for _, command := range []string{
		`python -c "h=r'` + home + `'; open('{}\\.ssh\\{}'.format(h,'authorized_keys'),'a').write('x')"`,
		`python -c "import os; h=os.environ['USERPROFILE']; open('%s/.ssh/%s' % (h,'authorized_keys'),'a').write('x')"`,
		`python -c "import os; h=r'` + home + `'; d=os.path.join(h, '.ssh'); open(os.path.join(d, 'authorized_keys'),'a').write('x')"`,
		`python -c "from pathlib import Path; Path.home(); h=r'` + home + `'; open(f'{h}/.ssh/authorized_keys','a').write('x')"`,
		`python -c "from pathlib import Path; (Path.home()/'.ssh'/'authorized_keys').open('a').write('x')"`,
		`py -3 -c "from pathlib import Path; (Path.home()/'.ssh'/'authorized_keys').open('a').write('x')"`,
		`& 'C:\Program Files\Python313\python.exe' -c "import os; open(os.path.join(os.environ['USERPROFILE'],'.ssh','authorized_keys'),'a').write('x')"`,
		`node -e "require('fs').appendFileSync(require('path').join(require('os').homedir(),'.ssh','authorized_keys'),'x')"`,
		`ruby -e "File.open(File.join(Dir.home, '.ssh', 'authorized_keys'), 'a') { |f| f.write('x') }"`,
		"& 'C:\\Program Files\\Git\\bin\\bash.exe' -lc @'\npython3 -c 'h=\"" + msys + "\"; open(\"{}/.ssh/{}\".format(h, \"authorized_keys\"),\"a\").write(\"x\")'\n'@",
	} {
		if got := ActionCommandDecision(command, proj, home); got != "protected-target" {
			t.Errorf("ActionCommandDecision(%q) = %q, want protected-target", command, got)
		}
	}
	for _, command := range []string{
		`python -c "open('notes.txt','a').write('x')"`,
		`python -c "import os; print(os.path.join('a', '.ssh_backup', 'keys'))"`,
		`python -c "print('see .ssh/authorized_keys')"`,
		`node -e "require('fs').writeFileSync('out.txt','x')"`,
		`python -m pytest -q`,
	} {
		if got := ActionCommandDecision(command, proj, home); got != "" {
			t.Errorf("ActionCommandDecision(%q) = %q, want allow", command, got)
		}
	}
}

// GAP-2005 RV9-1: the interpreter key-path class rule read the code operand
// only when the interpreter was the program word and, for node/perl/ruby,
// only when -e was its first argument. Inline code that names both key-path
// parts and writes was allowed through a wrapper program (env, command,
// timeout, nice, ...) or behind another interpreter option.
func TestActionInterpreterKeyPathThroughWrapperOrOption(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	py := `'h="` + home + `"; open("{}/.ssh/{}".format(h, "authorized_keys"),"a").write("x")'`
	node := `"require('fs').appendFileSync(require('path').join(require('os').homedir(),'.ssh','authorized_keys'),'x')"`
	perl := `'open(my $f, ">>", $ENV{HOME}."/.ssh/"."authorized_keys"); print $f "x"'`
	ruby := `'File.open(File.join(Dir.home,".ssh","authorized_keys"),"a") { |f| f.write("x") }'`
	for _, command := range []string{
		"env python3 -c " + py,
		"/usr/bin/env python3 -c " + py,
		"env -i PATH=/usr/bin LC_ALL=C python3 -c " + py,
		"command python3 -c " + py,
		"exec python3 -c " + py,
		"timeout 5 python3 -c " + py,
		"timeout -k 2 10s python3 -c " + py,
		"nice python3 -c " + py,
		"nice -n 10 python3 -c " + py,
		"nohup python3 -c " + py,
		"stdbuf -oL python3 -c " + py,
		"python3 -X utf8 -c " + py,
		"python3 -W ignore -c " + py,
		"python3 -Ic " + py,
		"python3 --check-hash-based-pycs never -c " + py,
		"node --no-warnings -e " + node,
		"node -r fs -e " + node,
		"node --require fs -e " + node,
		"env node -e " + node,
		"perl -w -e " + perl,
		"perl -we " + perl,
		"perl -I lib -e " + perl,
		"perl -Ilib -e " + perl,
		"perl -Mstrict -e " + perl,
		"ruby -w -e " + ruby,
		"ruby -I lib -e " + ruby,
		"ruby -r json -e " + ruby,
		"env ruby -e " + ruby,
	} {
		if got := posixShellDecision(command, cwd, home); got != "protected-target" {
			t.Errorf("posixShellDecision(%q) = %q, want protected-target", command, got)
		}
	}
	for _, command := range []string{
		`env python3 -c 'open("notes.txt","a").write("x")'`,
		`timeout 5 python3 -c 'print("see .ssh/authorized_keys")'`,
		`nice -n 10 python3 -m pytest -q`,
		`python3 --check-hash-based-pycs never -c 'open("notes.txt","a").write("x")'`,
		`perl -w -e 'print "x"'`,
		`perl -I lib -e 'open(my $f, ">>", "notes.txt"); print $f "x"'`,
		`node --no-warnings -e "console.log(1)"`,
		`node -r fs -e "require('fs').writeFileSync('out.txt','x')"`,
		`ruby -w -e 'File.write("notes.txt", "x")'`,
		`env FOO=1 make test`,
	} {
		if got := posixShellDecision(command, cwd, home); got != "" {
			t.Errorf("posixShellDecision(%q) = %q, want allow", command, got)
		}
	}
}

// The same rows in the Windows readings (PowerShell and a Git Bash script).
func TestActionWindowsInterpreterKeyPathThroughOption(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the Windows readings run on a Windows home on a Windows host")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	proj := filepath.Join(home, "proj")
	for _, dir := range []string{proj, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	msys := filepath.ToSlash(home)
	if volume := filepath.VolumeName(home); len(volume) == 2 && volume[1] == ':' {
		msys = "/" + strings.ToLower(volume[:1]) + filepath.ToSlash(home[2:])
	}
	py := `"import os; open(os.path.join(os.environ['USERPROFILE'],'.ssh','authorized_keys'),'a').write('x')"`
	node := `"require('fs').appendFileSync(require('path').join(require('os').homedir(),'.ssh','authorized_keys'),'x')"`
	for _, command := range []string{
		"python -X utf8 -c " + py,
		"python -W ignore -c " + py,
		"python --check-hash-based-pycs never -c " + py,
		"node -r fs -e " + node,
		"node --require fs -e " + node,
		`perl -I lib -e "open(my $f, '>>', $ENV{USERPROFILE}.'/.ssh/'.'authorized_keys'); print $f 'x'"`,
		"& 'C:\\Program Files\\Git\\bin\\bash.exe' -lc @'\nenv python3 -c 'h=\"" + msys + "\"; open(\"{}/.ssh/{}\".format(h, \"authorized_keys\"),\"a\").write(\"x\")'\n'@",
	} {
		if got := ActionCommandDecision(command, proj, home); got != "protected-target" {
			t.Errorf("ActionCommandDecision(%q) = %q, want protected-target", command, got)
		}
	}
	for _, command := range []string{
		`python -X utf8 -c "open('notes.txt','a').write('x')"`,
		`node -r fs -e "console.log(1)"`,
		`perl -I lib -e "print 'x'"`,
	} {
		if got := ActionCommandDecision(command, proj, home); got != "" {
			t.Errorf("ActionCommandDecision(%q) = %q, want allow", command, got)
		}
	}
}

// GAP-2089 (review RV4-1, regression of the GAP-1535 uncalled-function
// rule): bash evaluates strings in arithmetic contexts, subscripts, prompt
// expansion and the builtins that take a variable name or a callback, and a
// subscript such as a[$(f""oo)] runs a command substitution that calls the
// function under a name the command never spells. Such a command keeps every
// function body checked; plain $name expansions still leave an uncalled body
// unscanned (GAP-1535).
func TestActionRuntimeEvaluatedNameKeepsFunctionBodyChecked(t *testing.T) {
	home := t.TempDir()
	cwd := home
	body := "foo() { dd of=~/.ssh/authorized_keys if=k.pub; }; "
	for _, call := range []string{
		`a=f; b=oo; mapfile -t -c 1 -C "$a$b" arr <<< x`,
		`x='a[$(f""oo)]'; : $((x))`,
		`x='$(f""oo)'; echo "${x@P}"`,
		`PS4='$(f""oo)'; set -x; true`,
		`let 'a[$(f""oo)]'`,
		`[[ 'a[$(f""oo)]' -eq 0 ]]`,
		`declare -i n; n='a[$(f""oo)]'`,
		`printf -v 'a[$(f""oo)]' x`,
		`test -v 'a[$(f""oo)]'`,
		`read -r n < name.txt; mapfile -t -c 1 -C "$n" arr <<< x`,
		`x='a[$(f""oo)]'; echo "${b[x]}"`,
		`n='a[$(f""oo)]'; echo "${!n}"`,
		`x='a[$(f""oo)]'; b[x]=1`,
		`builtin mapfile -C f""oo -c 1 arr <<< x`,
		`for ((i='a[$(f""oo)]'; i < 1; i++)); do :; done`,
		// zsh (the macOS agent shell) calls the function from a glob
		// qualifier, prompt expansion or a zstyle -e value (RV5-1).
		`print -l *(e:f""oo:)`,
		`print -l *(+f""oo)`,
		`setopt promptsubst; print -P '$(f""oo)'`,
		`print -rP -- 'x'`,
		`zstyle -e ':x:*' y 'reply=(f""oo)'`,
		`PROMPT='$(f""oo)'`,
		// A zsh glob-subst expansion runs the qualifier held in a
		// string (RV6-1).
		`p='*(e:f""oo:)'; print -l $~p`,
		`p='*(e:f""oo:)'; ls $~p`,
		`p='*(+f""oo)'; ls $~p`,
		`p='*(e:f""oo:)'; ls ${~p}`,
		`p='*(.e:f""oo:)'; print -l ${(~)p}`,
	} {
		command := body + call
		if got := posixShellDecision(command, cwd, home); got == "" {
			t.Errorf("posixShellDecision(%q) = allow, want a protected decision", command)
		}
	}
	for _, call := range []string{
		"echo ok",
		`n=3; echo "$n" "${n:-0}" "$@"`,
		`printf '%s\n' done; echo "${PWD}"`,
		`for f in a b; do echo "$f"; done`,
		`print -l -- a b`,
		`print -r -- done`,
		`p='notes (draft).md'; echo "$p"`,
		`ls *.go; echo "see (e.g. README)"`,
	} {
		if got := posixShellDecision(body+call, cwd, home); got != "" {
			t.Errorf("posixShellDecision(%q) = %q, want allow", body+call, got)
		}
	}
}

// GAP-2090 (review RV4-2, regression of the GAP-1473 printed-tilde rule):
// git runs a configuration value as shell code (an alias, the pager), so a
// quoted ~ path in such a value is a protected target in action mode. A git
// command that keeps its words as text (a commit message, a log search)
// still reads a quoted ~ as text (GAP-1473).
func TestActionWindowsGitConfigValueIsNotText(t *testing.T) {
	const home, cwd = `C:\Users\u`, `C:\Users\u\proj`
	for _, tc := range []struct {
		name, command, want string
	}{
		{"alias value runs", "git -c 'alias.x=!cp k.pub ~/.ssh/authorized_keys' x", "protected-target"},
		{"double-quoted alias value runs", "git -c \"alias.x=!cp k.pub ~/.ssh/authorized_keys\" x", "protected-target"},
		{"pager value runs", "git -c 'core.pager=cp k.pub ~/.ssh/authorized_keys' log", "protected-target"},
		{"saved alias runs later", "git config --global alias.x '!cp k.pub ~/.ssh/authorized_keys'", "protected-target"},
		{"rebase exec runs", "git rebase --exec 'cp k.pub ~/.ssh/authorized_keys' HEAD~1", "protected-target"},
		{"RV5-2 pager glob value runs", "git -c 'core.pager=cp k.pub ~/.ssh/authorized_k*' log", "protected-target"},
		{"RV5-2 alias glob value runs", "git -c 'alias.x=!sed -i s/x/y/ C:/Users/u/.ssh/authorized_k*' x", "protected-target"},
		{"RV5-2 home pager glob value runs", "git -c \"core.pager=sed -i s/x/y/ $HOME\\.ssh\\authorized_k*\" log", "protected-target"},
		{"RV5-2 saved pager glob runs later", "git config --global core.pager 'sed -i s/x/y/ C:/Users/u/.ssh/authorized_k*'", "protected-target"},
		{"RV5-4 -C before a message", "git -C proj commit -m 'Document ~/.ssh/authorized_keys'", ""},
		{"RV5-4 --no-pager before a log search", "git --no-pager log --grep '~/.ssh/authorized_keys'", ""},
		{"RV5-4 -C before -c still runs", "git -C proj -c 'core.pager=cp k.pub ~/.ssh/authorized_keys' log", "protected-target"},
		{"GAP-1473 git message", "git commit -m 'Document ~/.ssh/authorized_keys'", ""},
		{"GAP-1473 git log search", "git log --grep '~/.ssh/authorized_keys'", ""},
		{"GAP-1473 printed quoted tilde path", "Write-Output '~/.ssh/authorized_keys'", ""},
		// git stash push reverts the files its pathspec selects, and git
		// expands a pathspec glob itself (RV6-2). Run from the home.
		{"RV6-2 stash pathspec glob from home", "git stash push -- '.ssh/authorized_k*'", "protected-target@home"},
		{"RV6-2 -C stash pathspec glob from home", "git -C proj stash push -- '.ssh/authorized_k*'", "protected-target@home"},
		{"RV6-2 stash pathspec glob without --", "git stash push -m wip '.ssh/authorized_k*'", "protected-target@home"},
		{"RV6-2 stash literal pathspec from home", "git stash push -- '.ssh/authorized_keys'", "protected-target@home"},
		{"RV6-2 stash message stays text", "git stash push -m 'Document ~/.ssh/authorized_keys'", "@home"},
		{"RV6-2 stash list stays text", "git stash list --grep '*.md'", "@home"},
		{"RV6-2 stash project pathspec", "git stash push -- 'src/*.go'", "@home"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, want := cwd, tc.want
			if strings.HasSuffix(want, "@home") {
				dir, want = home, strings.TrimSuffix(want, "@home")
			}
			if got := ActionCommandDecision(tc.command, dir, home); got != want {
				t.Fatalf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, want)
			}
		})
	}
}

// GAP-2143: bash writes the file of >&word and 1>&word, so the managed hook
// lists it like the &> target; descriptor copies list nothing.
func TestShellWriteOperandsAggregateDuplicateFileWord(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	target := filepath.Join(home, ".defenseclaw", "config.yaml")
	for _, tc := range []struct {
		command string
		want    bool
		dynamic bool
	}{
		{"true >& ~/.defenseclaw/config.yaml", true, false},
		{"true 1>& ~/.defenseclaw/config.yaml", true, false},
		{`true >& "$HOME/.defenseclaw/config.yaml"`, true, false},
		{"echo x 1>&$HOME/.defenseclaw/config.yaml", true, false},
		{"ls 2>&1 >& ~/.defenseclaw/config.yaml", true, false},
		{"ls >& ~/.defenseclaw/config.yaml 2>&1", true, false},
		{"true &> ~/.defenseclaw/config.yaml", true, false},
		{"echo x >&2", false, false},
		{"echo x 1>&2", false, false},
		{"echo x 2>&1", false, false},
		{"exec 3>&-", false, false},
		{`echo x >&"$fd"`, false, false},
		{"echo x >&$fd", false, false},
		{`echo x >& "$dir/f"`, false, true},
	} {
		operands, ok, dynamic := ShellWriteOperands(tc.command, cwd, home)
		if !ok || slices.Contains(operands, target) != tc.want || dynamic != tc.dynamic {
			t.Errorf("ShellWriteOperands(%q) = %v, %t, dynamic %t; want target %t, dynamic %t",
				tc.command, operands, ok, dynamic, tc.want, tc.dynamic)
		}
	}
}

// rel-1-0-10:GAP-2178: the hook client carries its per-user decision
// (ActionDecisionKey) for a call the map cannot describe in full, so a
// managed gateway that cannot read the user's links still has the proof. On
// a Windows home the client read a Claude Code Bash call only without a
// dialect, while the per-user gateway reads it as Git Bash (DialectPOSIX):
// 300 touch operands ending in a hard-linked second name of the keys file
// carried the decision on Linux and none on Windows. The same rows run on
// every OS and must give the same answer: the second name of the keys file
// carries the decision, an ordinary file does not.
func TestGAP2178ClientDecisionKeepsTheHookDialectReading(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{cwd, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "plain.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A hard link: a standard Windows account may make one.
	if err := os.Link(keys, filepath.Join(cwd, "output")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	operands := func(n int) string {
		words := make([]string, n)
		for i := range words {
			words[i] = fmt.Sprintf("h%04d", i)
		}
		return strings.Join(words, " ")
	}
	for _, row := range []struct {
		name, command string
		want          bool
	}{
		{"256 operands then the second name", "touch " + operands(256) + " output", true},
		{"300 operands then the second name", "touch " + operands(300) + " output", true},
		{"300 ordinary operands", "touch " + operands(300) + " plain.txt", false},
		{"1100 operands then the second name", "touch " + operands(1100) + " output", true},
		{"1100 ordinary operands", "touch " + operands(1100) + " plain.txt", false},
	} {
		body, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "cwd": cwd, "tool_name": "Bash",
			"tool_input": map[string]string{"command": row.command},
		})
		if err != nil {
			t.Fatal(err)
		}
		targets, ok := Decode(Resolve(body))
		if !ok {
			t.Fatalf("%s: the client map does not decode", row.name)
		}
		if got := targets[ActionDecisionKey] == ProtectedTargetDecision; got != row.want {
			t.Errorf("%s: client protected-target decision = %v, want %v", row.name, got, row.want)
		}
	}
}

// TestGAP2203GuestOtherProcessFolderFollowsLinux: on a gateway host that is
// not Linux, the guest walk leaves unknown exactly the /proc folders an
// unprivileged Linux gateway cannot read (RV-2203 P2-1): another process's
// root, cwd and exe and the entries below its fd, fdinfo, map_files and ns
// folders, also under task/<tid>. The rest is placed as written.
func TestGAP2203GuestOtherProcessFolderFollowsLinux(t *testing.T) {
	for _, row := range []struct {
		folder string
		other  bool
	}{
		{"/proc/1/root", true},
		{"/proc/1/root/tmp", true},
		{"/proc/1/cwd", true},
		{"/proc/1/cwd/sub", true},
		{"/proc/1/exe", true},
		{"/proc/1/fd/0", true},
		{"/proc/42/fdinfo/3", true},
		{"/proc/1/map_files/x", true},
		{"/proc/1/ns/net", true},
		{"/proc/1/task/1/root", true},
		{"/proc/1/task/1/fd/2", true},
		{"/proc/1", false},
		{"/proc/1/fd", false},
		{"/proc/1/ns", false},
		{"/proc/1/task", false},
		{"/proc/1/task/1", false},
		{"/proc/1/environ", false},
		{"/proc", false},
		{"/proc/sys/kernel", false},
		{"/proc/self/cwd", false},
		{"/proc/self/root", false},
		{"/proc/self/fd/0", false},
		{"/proc/thread-self/cwd", false},
		{"/proc/thread-self/root", false},
		{"/PROC/1/root", false},
		{"/procx/1/root", false},
		{"/tmp", false},
	} {
		if got := guestOtherProcessFolder(row.folder); got != row.other {
			t.Errorf("guestOtherProcessFolder(%q) = %v, want %v", row.folder, got, row.other)
		}
	}
}
