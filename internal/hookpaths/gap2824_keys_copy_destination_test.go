// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookpaths

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestGAP2824KeysCopyOnlyOntoAPlainFile: the read excuse of a cp or dd copy
// of the keys file holds only for a plain destination. A copy onto a shell
// startup file, an autostart, systemd, launch agent or git hook folder, a
// system folder (cron, sudoers, systemd), a fifo, or a link or linked
// folder to one keeps the block it had before the excuse
// (rel-1-0-10:GAP-2824), and a copy onto a second hard link of a startup
// file (GAP-2957). An exec that rebinds the output for the rest,
// with options (an attached -aNAME too, GAP-2950), through command or
// builtin, or read-write (<>), keeps it too (GAP-2825), and so does a write in a nested shell beside a copy
// (GAP-2826) and a cp --parents copy, which lands under the source's .ssh
// folder (GAP-2937); copies onto plain files, in the cwd, through a linked
// plain folder or in the temporary folder, stay allowed, and so does a read
// after an exec that only a subshell or a pipeline stage ran (GAP-2938) or
// that opens a descriptor nothing writes to (GAP-2954).
func TestGAP2824KeysCopyOnlyOntoAPlainFile(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	out := t.TempDir()
	for _, dir := range []string{
		filepath.Join(home, ".ssh"), filepath.Join(cwd, "backup"), filepath.Join(cwd, ".git", "hooks"),
		filepath.Join(home, ".config", "autostart"), filepath.Join(home, ".config", "systemd", "user"),
		filepath.Join(home, "Library", "LaunchAgents"), filepath.Join(home, "plain"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	for _, file := range []string{keys, filepath.Join(home, ".bashrc")} {
		if err := os.WriteFile(file, []byte("marker\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(home, ".bashrc"), filepath.Join(cwd, "hard")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(cwd, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"rc":       filepath.Join(home, ".bashrc"),
		"starts":   filepath.Join(home, ".config", "autostart"),
		"plainDir": filepath.Join(home, "plain"),
	} {
		if err := os.Symlink(target, filepath.Join(cwd, link)); err != nil {
			t.Fatal(err)
		}
	}
	rows := func(forms ...string) []string {
		values := make([]string, 0, len(forms))
		for _, form := range forms {
			values = append(values, strings.NewReplacer("KEYS", keys, "OUT", out).Replace(form))
		}
		return values
	}
	for _, command := range rows(
		"cp KEYS ~/.bashrc",
		"cp KEYS ~/.profile",
		"dd if=KEYS of=~/.zshrc",
		"cp KEYS ~/.config/autostart/k.desktop",
		"cp KEYS ~/.config/autostart/",
		"cp KEYS ~/.config/systemd/user/k.service",
		"cp KEYS ~/Library/LaunchAgents/k.plist",
		"cp KEYS .git/hooks/pre-commit",
		"cp KEYS /etc/cron.d/k",
		"cp KEYS /etc/sudoers.d/k",
		"dd if=KEYS of=/var/spool/cron/crontabs/k",
		"cp KEYS /etc/systemd/system/k.service",
		"cp KEYS pipe",
		"dd if=KEYS of=pipe",
		"cp KEYS rc",
		"cp KEYS hard",
		"dd if=KEYS of=hard",
		"exec 2>f.txt; cat KEYS >&2",
		"exec 3>f.txt; exec 1>&3; cat KEYS",
		"exec >f.txt && cat KEYS",
		"if true; then exec >f.txt; fi; cat KEYS",
		"if false; then true; else exec >f.txt; fi; cat KEYS",
		"true && exec >f.txt; cat KEYS",
		"false || exec >f.txt; cat KEYS",
		"command true && exec >f.txt; cat KEYS",
		"builtin true && exec >f.txt; cat KEYS",
		"command false || exec >f.txt; cat KEYS",
		"builtin false || exec >f.txt; cat KEYS",
		"command -v false && exec >f.txt; cat KEYS",
		"trap -p; true && exec >f.txt; cat KEYS",
		"builtin trap -p; true && exec >f.txt; cat KEYS",
		"command trap -p; true && exec >f.txt; cat KEYS",
		"exec >&f.txt; cat KEYS",
		"exec >&f.txt; cat KEYS >&2",
		"true | exec >f.txt; cat KEYS",
		"shopt -s lastpipe; true | exec >f.txt; cat KEYS",
		"shopt -s lastpipe; printf x | exec 3>f.txt; cat KEYS >&3",
		"exec 3>f.txt; exec 1<&3; cat KEYS",
		"exec 03>f.txt; exec 01<&03; cat KEYS",
		"exec 03>f.txt; exec 1>&03; cat KEYS",
		"exec {fd}>f.txt; cat KEYS >&$fd",
		"cp KEYS starts/k.desktop",
		"exec 3<>f.txt; cat KEYS >&3",
		"exec 01>f.txt; cat KEYS",
		"exec 001>>f.txt; cat KEYS",
		"exec 03>f.txt; cat KEYS >&3",
		"exec 3>f.txt; cat KEYS >&03",
		"exec 03<>f.txt; cat KEYS >&3",
		"exec 1<>f.txt; cat KEYS",
		"exec -- >f.txt; cat KEYS",
		"exec -c >f.txt; cat KEYS",
		"exec -aName >f.txt; cat KEYS",
		"exec -caName >f.txt; cat KEYS",
		"exec -la name >f.txt; cat KEYS",
		"exec $MISSING >f.txt; cat KEYS",
		"false() { true; }; false && eval 'exec >f.txt'; cat KEYS",
		"echo() { false() { true; }; }; echo hi; false && eval 'exec >f.txt'; cat KEYS",
		"for i in 1 2; do false && eval 'exec >f.txt'; false() { true; }; done; cat KEYS",
		"command exec ${MISSING:-} >f.txt && cat KEYS",
		"builtin exec $MISSING >f.txt; cat KEYS",
		"command exec >f.txt; cat KEYS",
		"command -- exec >f.txt; cat KEYS",
		"command -p -- exec >f.txt; cat KEYS",
		"builtin exec >f.txt; cat KEYS",
		"cp KEYS backup.pub; sh -c 'echo x > f.txt'",
		"cp --parents KEYS backup/",
		"cp --par KEYS backup/",
		"exec >f.txt; (cat KEYS)",
	) {
		if got := ActionCommandDecision(command, cwd, home); got != "protected-target" {
			t.Errorf("%q: decision %q, want protected-target", command, got)
		}
	}
	for _, command := range rows(
		"cp KEYS backup.pub",
		"cp KEYS backup/",
		"dd if=KEYS of=backup/k",
		"cp KEYS plainDir/k",
		"cp KEYS OUT/k",
		"(exec -c >backup/k); cat KEYS",
		"(exec >backup/k); cat KEYS",
		"exec 3<>f.txt; cat KEYS",
		"if false; then exec >f.txt; fi; cat KEYS",
		"if true; then true; else exec >f.txt; fi; cat KEYS",
		"false && exec >f.txt; cat KEYS",
		"false && eval 'exec >f.txt'; cat KEYS",
		"for i in 1 2; do false && eval 'exec >f.txt'; done; cat KEYS",
		"true || eval 'exec >f.txt'; cat KEYS",
		"if false; then eval 'exec >f.txt'; fi; cat KEYS",
		"true || exec >f.txt; cat KEYS",
		"command false && exec >f.txt; cat KEYS",
		"builtin false && exec >f.txt; cat KEYS",
		"command true || exec >f.txt; cat KEYS",
		"builtin true || exec >f.txt; cat KEYS",
		"if command false; then exec >f.txt; fi; cat KEYS",
		"if builtin false; then exec >f.txt; fi; cat KEYS",
		"command -p false && exec >f.txt; cat KEYS",
		"builtin -- false && exec >f.txt; cat KEYS",
		"trap -p; false && exec >f.txt; cat KEYS",
		"trap; false && exec >f.txt; cat KEYS",
		"trap -p EXIT; false && exec >f.txt; cat KEYS",
		"trap -l; false && exec >f.txt; cat KEYS",
		"alias -p; false && exec >f.txt; cat KEYS",
		"alias false; false && exec >f.txt; cat KEYS",
		"enable -p; false && exec >f.txt; cat KEYS",
		"enable -n; false && exec >f.txt; cat KEYS",
		"command -v trap; false && exec >f.txt; cat KEYS",
		"builtin trap -p; false && exec >f.txt; cat KEYS",
		"command trap -p; false && exec >f.txt; cat KEYS",
		"exec 3>f.txt; cat KEYS",
		"exec >&/dev/null; cat KEYS",
		"exec >&/dev/null; cat KEYS >&2",
		"exec >f.txt && cat KEYS >/dev/null",
		"exec 3>f.txt; exec 2<&3; cat KEYS",
		"exec 2>f.txt; cat KEYS",
		"exec $MISSING 2>f.txt; cat KEYS",
		"command -- exec 2>f.txt; cat KEYS",
		"builtin -- exec >f.txt; cat KEYS",
		"command exec ${MISSING:-} >/dev/null; cat KEYS",
		"exec 02>f.txt; cat KEYS",
		"exec 001>&2; cat KEYS",
		"exec 3>/dev/null; true >&3; exec 3<>f.txt; cat KEYS",
		"if false; then true >&3; fi; exec 3<>f.txt; cat KEYS",
		"exec 3<>f.txt; cat KEYS; true >&3",
		"exec 3<>f.txt; (true >&3); cat KEYS",
		"exec <>f.txt; cat KEYS",
		"exec >backup/k | true; cat KEYS",
		"shopt -s lastpipe; exec >backup/k | true; cat KEYS",
		"shopt -s lastpipe; exec 3>backup/k | true; cat KEYS >&3",
	) {
		if got := ActionCommandDecision(command, cwd, home); got != "" {
			t.Errorf("%q: decision %q, want allow", command, got)
		}
	}
}

func TestGAP3185WrappedTruthNameRebindingKeepsExecReachable(t *testing.T) {
	for _, command := range []string{
		"command() { true; }; command false && exec >f.txt; cat ~/.ssh/authorized_keys",
		"builtin() { true; }; builtin false && exec >f.txt; cat ~/.ssh/authorized_keys",
		"trap 'false() { true; }' DEBUG; false && exec >f.txt; cat ~/.ssh/authorized_keys",
		"trap() { false() { true; }; }; trap -p; false && exec >f.txt; cat ~/.ssh/authorized_keys",
	} {
		file, ok := parseShell(command)
		if !ok || len(file.Stmts) == 0 {
			t.Fatalf("parse failed for %q", command)
		}
		read := file.Stmts[len(file.Stmts)-1]
		if !actionExecRebindsOutput(file, "/home/u", read) {
			t.Errorf("%q: reachable exec was pruned", command)
		}
	}
}

func TestGAP3185RepeatedTruthRebindKeepsHiddenOutputReachable(t *testing.T) {
	for _, command := range []string{
		"for i in 1 2; do false && eval 'exec >f.txt'; false() { true; }; done; cat ~/.ssh/authorized_keys",
		"for i in 1 2; do if false; then eval 'exec >f.txt'; fi; false() { true; }; done; cat ~/.ssh/authorized_keys",
		"echo() { false() { true; }; }; echo hi; false && eval 'exec >f.txt'; cat ~/.ssh/authorized_keys",
	} {
		file, ok := parseShell(command)
		if !ok || len(file.Stmts) == 0 {
			t.Fatalf("parse failed for %q", command)
		}
		readStart := int(file.Stmts[len(file.Stmts)-1].Pos().Offset())
		if !actionExecUnknownOutputBeforeRead(file, "/home/u", readStart) {
			t.Errorf("%q: repeated truth-name rebind hid the output change", command)
		}
	}
	command := "for i in 1 2; do false && eval 'exec >f.txt'; done; cat ~/.ssh/authorized_keys"
	file, ok := parseShell(command)
	if !ok || len(file.Stmts) == 0 {
		t.Fatalf("parse failed for %q", command)
	}
	readStart := int(file.Stmts[len(file.Stmts)-1].Pos().Offset())
	if actionExecUnknownOutputBeforeRead(file, "/home/u", readStart) {
		t.Errorf("%q: fixed false branch in a loop changed the plain output answer", command)
	}
	for _, command := range []string{
		"echo() { :; }; echo hi; false && eval 'exec >f.txt'; cat ~/.ssh/authorized_keys",
		"echo() { false() { true; }; }; false && eval 'exec >f.txt'; cat ~/.ssh/authorized_keys",
	} {
		file, ok := parseShell(command)
		if !ok || len(file.Stmts) == 0 {
			t.Fatalf("parse failed for %q", command)
		}
		readStart := int(file.Stmts[len(file.Stmts)-1].Pos().Offset())
		if actionExecUnknownOutputBeforeRead(file, "/home/u", readStart) {
			t.Errorf("%q: uncalled or plain function changed the output answer", command)
		}
	}
}

func TestTruthStateIndirectAliasAssignmentKeepsExecReachable(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, prefix string
		want         string
	}{
		{"read alias assignment", "shopt -s expand_aliases; read -r 'BASH_ALIASES[false]' <<< true; ", "protected-target"},
		{"mapfile callback", "mapfile -C 'false() { true; }; :' -c 1 -t ordinary <<< true; ", "protected-target"},
		{"zsh print assignment", "print -v 'aliases[false]' true; ", "protected-target"},
		{"zsh emulate callback", "emulate zsh -c 'alias false=true'; ", "protected-target"},
		{"plain read twin", "read -r ordinary <<< true; ", ""},
		{"plain mapfile twin", "mapfile -t ordinary <<< true; ", ""},
		{"plain print twin", "print hello; ", ""},
		{"plain emulate twin", "emulate zsh; ", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			command := row.prefix + "false && exec >out; cat " + keys
			if got := ActionCommandDecision(command, home, home); got != row.want {
				t.Errorf("decision %q, want %q", got, row.want)
			}
		})
	}
}

func TestTruthStateArithmeticEvaluationKeepsExecReachable(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ form, want string }{
		{"shopt -s expand_aliases; (( BASH_ALIASES[true]=1 )); true || exec >out; cat KEYS", "protected-target"},
		{"shopt -s expand_aliases; [[ 'BASH_ALIASES[true]=1' -eq 1 ]]; true || exec >out; cat KEYS", "protected-target"},
		{"shopt -s expand_aliases; true <<< $((BASH_ALIASES[true]=1)); true || exec >out; cat KEYS", "protected-target"},
		{"(( BASH_ALIASES[true]=1 )); true || exec >out; cat KEYS", "protected-target"},
		{"[[ 'BASH_ALIASES[true]=1' -eq 1 ]]; true || exec >out; cat KEYS", "protected-target"},
		{"true <<< $((BASH_ALIASES[true]=1)); true || exec >out; cat KEYS", "protected-target"},
		{"(( n=1 )); true || exec >out; cat KEYS", ""},
		{"[[ 1 -eq 1 ]]; true || exec >out; cat KEYS", ""},
		{"true <<< $((1+1)); true || exec >out; cat KEYS", ""},
		{"set -euo pipefail; false && exec >out; cat KEYS", ""},
	} {
		command := strings.ReplaceAll(row.form, "KEYS", keys)
		if got := ActionCommandDecision(command, home, home); got != row.want {
			t.Errorf("%q: decision %q, want %q", row.form, got, row.want)
		}
	}
}

func TestTruthStateHereDocumentExpansionKeepsExecReachable(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ body, want string }{
		{"$((functions[true]=1))", "protected-target"},
		{"${ eval 'true() { return 1; }'; }", "protected-target"},
		{"${| eval 'true() { return 1; }'; }", "protected-target"},
		{"plain", ""},
		{"$(date)", ""},
		{"${HOME}", ""},
	} {
		// The heredoc expands for ':' before the condition, although its
		// body occurs in the source after the protected-file read.
		command := ": <<EOF; true || exec >out; cat " + keys + "\n" + row.body + "\nEOF\n"
		if got := ActionCommandDecision(command, home, home); got != row.want {
			t.Errorf("body %q: decision %q, want %q", row.body, got, row.want)
		}
	}
}

func TestCurrentShellSubstitutionExecKeepsProtectedRead(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ form, want string }{
		{": ${| exec >out; }; cat KEYS", "protected-target"},
		{": ${ exec >out; }; cat KEYS", "protected-target"},
		{": <<EOF; cat KEYS\n${| exec >out; }\nEOF\n", "protected-target"},
		{": $(exec >out); cat KEYS", ""},
	} {
		command := strings.ReplaceAll(row.form, "KEYS", keys)
		if got := ActionCommandDecision(command, home, home); got != row.want {
			t.Errorf("%q: decision %q, want %q", row.form, got, row.want)
		}
	}
}

func TestShellEvaluatedCodeKeepsPersistentOutput(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	step := filepath.Join(home, "step.sh")
	if err := os.WriteFile(step, []byte("exec >out\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ form, want string }{
		{"eval 'exec >out'; cat KEYS", "protected-target"},
		{"builtin eval 'exec >out'; cat KEYS", "protected-target"},
		{"builtin ${E:-eval} 'exec >out'; cat KEYS", "protected-target"},
		{"command -p -p eval 'exec >out'; cat KEYS", "protected-target"},
		{"mapfile -tC 'exec >out #' -c 1 a <<<x; cat KEYS", "protected-target"},
		{"enable -f ./redirect.so x; cat KEYS", "protected-target"},
		{"trap 'exec >out' DEBUG; cat KEYS", "protected-target"},
		{"source STEP; cat KEYS", "protected-target"},
		{"eval; cat KEYS", ""},
		{"trap -p; cat KEYS", ""},
		{"alias -p; cat KEYS", ""},
		{"command -v eval; cat KEYS", ""},
		{"command -p ls; cat KEYS", ""},
		{"mapfile -t a <<<x; cat KEYS", ""},
		{"command -pv eval; cat KEYS", ""},
		{"enable -p; cat KEYS", ""},
		{"enable -n; cat KEYS", ""},
	} {
		command := strings.NewReplacer("KEYS", keys, "STEP", step).Replace(row.form)
		if got := ActionCommandDecision(command, home, home); got != row.want {
			t.Errorf("%q: decision %q, want %q", row.form, got, row.want)
		}
	}
}
