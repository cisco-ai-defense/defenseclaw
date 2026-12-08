// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gateway

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestOtherHomeTildeUnknownCWDKeepsProtectedReading(t *testing.T) {
	const home = "/home/alice"
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if sameHostAccountLookup(missing, nil).placement == accountFound {
		t.Skip("fixture account unexpectedly resolved")
	}
	for _, cwd := range []string{"", "relative"} {
		request := trustedActionRequest{Input: actionfacts.Input{
			Tool: "Bash", Command: "truncate -s0 ~" + missing + "/../alice/proj/notes.txt",
			CWD: cwd, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
		}}
		if otherHomeTildeReleaseParity(request, actionfacts.Facts{ActiveHome: home}) {
			t.Errorf("unknown working directory %q treated literal tilde reach as absent", cwd)
		}
	}
}

func TestOtherHomeTildeUnknownCWDCannotDismissLiteralSymlink(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	target := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	pivot := filepath.Join(root, "pivot")
	actualCWD := filepath.Join(root, "cwd")
	for _, dir := range []string{pivot, actualCWD} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := os.Symlink(pivot, filepath.Join(actualCWD, "~"+missing)); err != nil {
		t.Fatal(err)
	}
	literal := filepath.Join(actualCWD, "~"+missing) + "/../alice/.claude/settings.json"
	targetInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	reachedInfo, err := os.Stat(literal)
	if err != nil || !os.SameFile(targetInfo, reachedInfo) {
		t.Fatalf("literal prefix did not reach the protected fixture: %v", err)
	}
	input := actionfacts.Input{
		Tool: "Bash", Command: "nice truncate -s0 ~" + missing + "/../alice/.claude/settings.json",
		CWD: "", ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
	}
	memo := &accountLookupMemo{values: map[string]accountLookupResult{missing: {placement: accountLocalMiss}}}
	request := trustedActionRequest{Input: input, ManagedInstall: true, accountLookup: memo}
	if otherHomeTildeReleaseParity(request, actionfacts.Analyze(input)) {
		t.Fatal("missing CWD dismissed a literal symlink that reaches protected state")
	}
}

func TestOtherHomeTildeProxyStandInCWDKeepsProtectedReading(t *testing.T) {
	const home = "/home/alice"
	standIn := t.TempDir()
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	memo := &accountLookupMemo{values: map[string]accountLookupResult{missing: {placement: accountLocalMiss}}}
	for _, command := range []string{
		"truncate -s0 ~" + missing + "/../alice/proj/notes.txt",
		"nice truncate -s0 ~" + missing + "/../alice/.claude/settings.json",
	} {
		input := actionfacts.Input{
			Tool: "Bash", Command: command, CWD: standIn, StandInCWD: standIn,
			ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
		}
		request := trustedActionRequest{Input: input, ManagedInstall: true, accountLookup: memo}
		if otherHomeTildeReleaseParity(request, actionfacts.Analyze(input)) {
			t.Errorf("proxy stand-in directory dismissed protected reading for %q", command)
		}
	}
}

func TestOtherHomeTildeSandboxGuestCannotUseHostAccountMiss(t *testing.T) {
	const home = "/home/alice"
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if sameHostAccountLookup(missing, nil).placement == accountFound {
		t.Skip("fixture account unexpectedly resolved")
	}
	for _, row := range []struct {
		name         string
		sandboxGuest bool
		guestCWD     string
	}{
		{"sandbox context", true, ""},
		{"guest working directory", false, "/sandbox"},
	} {
		t.Run(row.name, func(t *testing.T) {
			request := trustedActionRequest{
				Input: actionfacts.Input{
					Tool: "Bash", Command: "truncate -s0 ~" + missing + "/../alice/proj/notes.txt",
					CWD: t.TempDir(), ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
				},
				sandboxGuest: row.sandboxGuest, SandboxGuestCWD: row.guestCWD,
			}
			if otherHomeTildeReleaseParity(request, actionfacts.Facts{ActiveHome: home}) {
				t.Fatal("guest account namespace used the gateway host's getent miss")
			}
		})
	}
}

func TestUnresolvedOtherHomeTildeKeepsPlainProtectedReading(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home, cwd = "/home/alice", "/home"
	det111SetFlavor(t, false, home)
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := user.Lookup(missing); err == nil {
		t.Fatal("fixture account unexpectedly exists")
	}
	if _, err := os.Lstat(filepath.Join(cwd, "~"+missing)); !os.IsNotExist(err) {
		t.Fatal("fixture literal tilde directory is not absent")
	}
	target := "~" + missing + "/../alice/.claude/settings.json"
	plain := "truncate -s0 " + target
	commands := []string{
		plain,
		"chrt -i 0 " + plain,
		"doas " + plain,
		"flock /tmp/dcwrapnl.lock " + plain,
		"ionice -c3 " + plain,
		"setsid " + plain,
		"stdbuf -oL " + plain,
		"taskset 0x1 " + plain,
		"env X=1 printf x > " + target,
		"nice -n 5 " + plain,
		"env " + plain,
		`\env ` + plain,
		`e\nv ` + plain,
		`/usr/bin/\env X=1 ` + plain,
		`\sudo ` + plain,
		`env \HOME=/tmp ` + plain,
	}
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for index, command := range commands {
			for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, command) {
				// The release reader allowed these seven managed hook wrapper
				// cells with an unresolved prefix; positive account or client
				// evidence still promotes the target.
				if pack.managed && strings.HasPrefix(route, "hook-") && index >= 1 && index <= 7 {
					if !strings.HasPrefix(got, "allow ") {
						t.Errorf("%s %s case=%d: new protected promotion %q", pack.name, route, index, got)
					}
				} else if !strings.HasPrefix(got, "block ") || !strings.Contains(got, "persistence.ssh_authorized_keys_command") {
					t.Errorf("%s %s case=%d: weaker than plain protected reading %q", pack.name, route, index, got)
				}
			}
		}
	}
}

func TestOtherHomeTildeCreationAndResolvableAccountKeepProtectedWrite(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home, cwd = "/home/alice", "/home"
	det111SetFlavor(t, false, home)
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	current, err := user.Current()
	if err != nil || filepath.Dir(current.HomeDir) != cwd || current.Username == "alice" {
		t.Skip("requires a distinct local account under /home")
	}
	commands := []string{
		"mkdir -p '~" + missing + "' && truncate -s0 ~" + missing + "/../alice/.claude/settings.json",
		"env X=1 truncate -s0 ~" + current.Username + "/../alice/.claude/settings.json",
	}
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for index, command := range commands {
			for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, command) {
				if !strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s case=%d: protected twin %q", pack.name, route, index, got)
				}
			}
		}
	}
}

func TestUnresolvedOtherHomeTildeOrdinaryWriteIsNotBlocked(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home, cwd = "/home/alice", "/home"
	det111SetFlavor(t, false, home)
	plain := "truncate -s0 ~bob/../alice/proj/notes.txt"
	commands := []string{
		plain,
		"chrt -i 0 " + plain,
		"doas " + plain,
		"flock /tmp/dcwrapnl.lock " + plain,
		"ionice -c3 " + plain,
		"setsid " + plain,
		"stdbuf -oL " + plain,
		"taskset 0x1 " + plain,
	}
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for index, command := range commands {
			for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, command) {
				if strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s case=%d: ordinary write blocked: %q", pack.name, route, index, got)
				}
			}
		}
	}
}

func TestUnresolvedOtherHomeTildeNestedFolderDoubt(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	const home, cwd = "/home/alice", "/home/alice/proj"
	det111SetFlavor(t, false, home)
	missing := "dcwrapnlmissing" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := user.Lookup(missing); err == nil {
		t.Fatal("fixture account unexpectedly exists")
	}
	plain := "truncate -s0 ~" + missing + "/../alice/proj/notes.txt"
	commands := []string{
		plain,
		"chrt -i 0 " + plain,
		"doas " + plain,
		"flock /tmp/dcwrapnl.lock " + plain,
		"ionice -c3 " + plain,
		"setsid " + plain,
		"stdbuf -oL " + plain,
		"taskset 0x1 " + plain,
	}
	if wrapNLRaceSubset {
		commands = commands[:2] // the plain spelling and one wrapper
	}
	for _, command := range commands {
		for _, pack := range gap0437Packs {
			handlers, _ := det111Handlers(t, pack)
			for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, command) {
				// Managed hook peers have no authoritative local CWD in this
				// write reading. Their unresolved literal prefix remains doubt.
				wantBlock := pack.managed && (route == "hook-cc" || route == "hook-codex")
				if blocked := strings.HasPrefix(got, "block "); blocked != wantBlock {
					t.Errorf("%s %s: nested-folder doubt block=%t, want %t: %q", pack.name, route, blocked, wantBlock, got)
				}
			}
		}
	}
}
