// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// dynamicToolProject is a project in a home, both on disk.
func dynamicToolProject(t *testing.T) (home, project string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rows")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project = filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(project, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	return home, project
}

// The directory walk opens a statement's redirects before its command runs,
// and says why a later write is unknown: a program named at run time
// (DynamicProgram) or a directory change it cannot follow (DirectoryChange).
func TestShellDirectoryDynamicToolCause(t *testing.T) {
	home, project := dynamicToolProject(t)
	const (
		none    = ShellDirectoryUnknownNone
		program = ShellDirectoryUnknownDynamicProgram
		change  = ShellDirectoryUnknownDirectoryChange
	)
	for _, group := range []struct {
		name string
		want ShellDirectoryUnknownCause
		rows []string
	}{
		{"own redirect is opened before the program runs", none, []string{
			`$TOOL run > $OUT`, `"$TOOL" run >> "$OUT"`, `$TOOL run > $OUT 2>&1`, `$TOOL run &> $OUT`, `$TOOL run > out.txt`,
			`$(which pytest) run > $OUT`, `cd sub && $TOOL run > $OUT`, `cd "$D" > $OUT`, `eval "$C" > $OUT`,
		}},
		{"program variable set to an ordinary program", none, []string{
			`TOOL=pytest; $TOOL run; echo x > $OUT`, `TOOL=pytest && $TOOL run; echo x > $OUT`,
			`TOOL=pytest && $TOOL run && echo x > $OUT`, `TOOL=pytest && OUT=o && $TOOL run && echo x > $OUT`,
			`export TOOL=pytest; $TOOL run; echo x > $OUT`, `TOOL=pytest; $TOOL a; "${TOOL}" b; echo x > $OUT`,
			`if true; then TOOL=pytest; else TOOL=go; fi; $TOOL run; echo x > $OUT`,
			`f() { TOOL=pytest; }; f; $TOOL run; echo x > $OUT`,
		}},
		{"unresolved program before a later redirect", program, []string{
			`$TOOL run; echo x > $OUT`, `$TOOL run && echo x > "$OUT"`, `$TOOL check .; echo x > $OUT`,
			`$TOOL a > $OUT; $TOOL b > $OUT`, `if $TOOL run; then echo ok > $OUT; fi`, `cd /tmp && $TOOL run; echo x > $OUT`,
			`run() { "$@"; }; run make; echo x > $OUT`, `git commit -m "fix cd"; $TOOL run; echo x > $OUT`,
			`sh -c '$TOOL run; echo x > $OUT'`, `TOOL=$(which pytest); $TOOL run; echo x > $OUT`,
		}},
		{"assignment that may not hold", program, []string{
			`TOOL=pytest & $TOOL run; echo x > $OUT`, `true && TOOL=pytest; $TOOL run; echo x > $OUT`,
			`TOOL=pytest || $TOOL run; echo x > $OUT`, `(TOOL=pytest); $TOOL run; echo x > $OUT`,
			`TOOL=pytest $TOOL run; echo x > $OUT`, `read TOOL; TOOL=pytest; $TOOL run; echo x > $OUT`,
			`f() { return; TOOL=pytest; }; f; $TOOL run; echo x > $OUT`, `if x; then TOOL=pytest; fi; $TOOL run; echo x > $OUT`,
			`TOOL=pytest; unset TOOL; $TOOL run; echo x > $OUT`, `TOOL=rsync; $TOOL -a a b; echo x > $OUT`,
		}},
		{"a later turn of a loop opens the redirect after the program", program, []string{
			`for i in 1 2; do $TOOL run > $OUT; done`, `while true; do $TOOL run > $OUT; done`, `while $TOOL run > $OUT; do :; done`,
		}},
		{"authorized-keys name after an unresolved program", change, []string{
			`$TOOL run; echo x > authorized_keys`, `$TOOL run; echo x > Authorized_Keys.`, `$TOOL run; echo x | tee authorized_keys`,
		}},
		{"unresolved directory change", change, []string{
			`cd "$DIR"; echo x > $OUT`, `cd "$DIR" && echo x > $OUT`, `pushd "$DIR"; echo x > $OUT`, `popd; echo x > $OUT`,
			`eval "$CMD"; echo x > $OUT`, `source "$S"; echo x > $OUT`, `. "$S"; echo x > $OUT`, `env -C "$DIR" sh -c 'echo x > $OUT'`,
			`cd "$DIR"; $TOOL run > $OUT`, `cd ~/.ssh; echo x > $OUT`, `while true; do cd "$DIR" && echo x > $OUT; done`,
		}},
		{"the directory change is the stronger cause", change, []string{
			`$TOOL run; cd "$DIR"; echo x > $OUT`, `cd "$DIR"; $TOOL run; echo x > $OUT`, `$TOOL run; echo x > $OUT; cd "$DIR"; echo x > $OUT`,
			`cd "$DIR"; echo x > $OUT; cd /tmp; $TOOL run; echo x > $OUT`, `$TOOL run; cd sub; echo x > $OUT`,
			`if $TOOL run; then cd "$DIR"; fi; echo x > $OUT`,
		}},
		{"the text holds the builtin the program word names", change, []string{
			`TOOL=cd; $TOOL "$DIR"; echo x > $OUT`, `T=c''d; $T "$DIR"; echo x > $OUT`, `T=cd; U=$T; $U "$DIR"; echo x > $OUT`,
			`T=$(echo cd); $T "$DIR"; echo x > $OUT`, `${T:-cd} "$DIR"; echo x > $OUT`, `$TOOL cd "$DIR"; echo x > $OUT`,
			`read T <<< cd; $T "$DIR"; echo x > $OUT`, `arr=(cd "$DIR"); "${arr[@]}"; echo x > $OUT`,
			`set -- cd "$DIR"; "$@"; echo x > $OUT`, `run() { "$@"; }; run cd "$DIR"; echo x > $OUT`,
			`run() { $1; }; run "cd $DIR"; echo x > $OUT`, `f() { cd "$DIR"; }; F=f; $F; echo x > $OUT`,
			`for T in cd; do $T "$DIR"; done; echo x > $OUT`,
		}},
		{"function call", none, []string{
			`f() { cd /tmp; }; f > $OUT`, `f() { cd "$DIR"; }; f > $OUT`, `f() { cd /tmp; }; f; echo x > $OUT`,
			`f() { $TOOL run > $OUT; }; f`, `f() { cd "$DIR"; }; echo x > $OUT`,
		}},
		{"function that changes to an unknown directory", change, []string{
			`f() { cd "$DIR"; }; f; echo x > $OUT`, `f() { cd "$DIR"; echo x > $OUT; }; f > log`,
		}},
		{"function that runs an unresolved program", program, []string{
			`f() { $TOOL run; }; f; echo x > $OUT`, `f() { $TOOL run; echo x > $OUT; }; f`,
		}},
		// rel-1-0-10:GAP-1050: fixed text that names another file is that
		// file wherever the shell is.
		{"fixed ordinary last element", none, []string{
			`$TOOL run; echo x > "$D/pid"`, `cd "$DIR"; echo x > "$D/pid"`, `eval "$CMD"; echo x > $D/owner.log`, `$TOOL run; echo x > out.txt`,
		}},
		{"last element that may name a keys file", change, []string{
			`cd "$DIR"; echo x > "$D/$F"`, `eval "$CMD"; echo x > "$D/authorized_keys"`, `eval "$CMD"; echo x > "$D/.."`,
		}},
	} {
		t.Run(group.name, func(t *testing.T) {
			for _, command := range group.rows {
				_, unknown, cause := ShellDirectoryWriteOperandsWithCause(command, project, home, nil, false, false)
				if cause != group.want || unknown != (group.want != none) {
					t.Errorf("%s: unknown=%v cause=%d, want cause %d", command, unknown, cause, group.want)
				}
				if _, plain := ShellDirectoryWriteOperands(command, project, home, nil, false, false); plain != unknown {
					t.Errorf("%s: ShellDirectoryWriteOperands unknown=%v, with the cause %v", command, plain, unknown)
				}
			}
		})
	}
}

// A static redirect of a command that changes the directory is placed in the
// folder the shell stood in when it opened it; the next statement's is placed
// in the new one.
func TestShellDirectoryDynamicToolPlacesRedirectBeforeTheCommand(t *testing.T) {
	home, project := dynamicToolProject(t)
	for command, want := range map[string]string{
		`f() { cd sub; }; f > out.txt`:         filepath.Join(project, "out.txt"),
		`f() { cd sub; }; f; echo x > out.txt`: filepath.Join(project, "sub", "out.txt"),
		`cd sub && $TOOL run > out.txt`:        filepath.Join(project, "sub", "out.txt"),
	} {
		writes, unknown := ShellDirectoryWriteOperands(command, project, home, nil, false, false)
		if unknown || len(writes) == 0 {
			t.Errorf("%s: writes %v unknown=%v, want %s", command, writes, unknown, want)
		}
		for _, write := range writes {
			if write.Path != want {
				t.Errorf("%s: writes %s, want only %s", command, write.Path, want)
			}
		}
	}
}

// The hook client leaves its write map complete when a program named at run
// time is the only doubt, unless the command names a protected file, and it
// reads the value of a program variable the text has certainly set.
func TestShellDirectoryDynamicToolClientEvidence(t *testing.T) {
	home, project := dynamicToolProject(t)
	for command, incomplete := range map[string]bool{
		`$TOOL run > $OUT`:                       false,
		`$TOOL run; echo x > $OUT`:               false,
		`$TOOL ~/.ssh; echo x > $OUT`:            true,
		`$TOOL ~/.s"s"h; echo x > $OUT`:          true,
		`$TOOL ~/.defenseclaw; echo x > $OUT`:    true,
		`$TOOL run; echo x > authorized_keys`:    true,
		`cd "$DIR"; echo x > $OUT`:               true,
		`$TOOL run; cd "$DIR"; echo x > $OUT`:    true,
		`TOOL=pytest && $TOOL run; echo > $OUT`:  false,
		`TOOL=cd && $TOOL "$DIR"; echo x > $OUT`: true,
	} {
		if _, got := clientShellDirectoryWrites(command, project, home, map[string]string{}); got != incomplete {
			t.Errorf("%s: incomplete=%v, want %v", command, got, incomplete)
		}
	}
	for command, want := range map[string]string{
		`TOOL=pytest; $TOOL run; echo x > $OUT`:                   "dynamic-argument",
		`TOOL=pytest && $TOOL run; echo x > $OUT`:                 "dynamic-argument",
		`export TOOL=pytest; $TOOL run; echo x > $OUT`:            "dynamic-argument",
		`TOOL=pytest; mkdir b; $TOOL run; echo x > $OUT`:          "dynamic-argument",
		`TOOL=pytest; if true; then $TOOL run; fi; echo > $OUT`:   "dynamic-argument",
		`$TOOL run; echo x > $OUT`:                                "dynamic-command",
		`true && TOOL=pytest; $TOOL run; echo x > $OUT`:           "dynamic-command",
		`TOOL=pytest && TOOL=go && $TOOL x; $TOOL y; echo > $OUT`: "dynamic-command",
		`read TOOL; TOOL=pytest && $TOOL run; echo x > $OUT`:      "dynamic-command",
	} {
		if got := ActionCommandAuditReason(command, project, home); got != want {
			t.Errorf("%s: client reason %q, want %q", command, got, want)
		}
	}
}
