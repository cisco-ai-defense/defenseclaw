// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP2633KeysContentIntoAFileKeepsItsTierAnswer: the read excuse of the
// keys file (owner A1: cp KEYS report.pub) holds only in a command that
// writes nothing else. The content sent into a file by a redirect on an
// enclosing group, by a copy onto /dev/stdout after exec > f, or by a
// program that writes what it read (sort -o, tar cf) keeps its block in
// every tier, and a read beside an unrelated write keeps the managed alert
// it had (rel-1-0-10:GAP-2633, GAP-2634, GAP-2635, GAP-2636): each row is
// the rel answer, the ruled copy and a plain read allow.
func TestGAP2633KeysContentIntoAFileKeepsItsTierAnswer(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	for _, dir := range []string{proj, filepath.Dir(keys)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keys, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "x"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "step.sh"), []byte("exec >f.txt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	judge := gap2314Judge(t, home)
	// alertTiers: the tiers where a read beside another write is an alert
	// (strict tiers block it).
	alertTiers := map[string]bool{"default": true, "permissive": true, "managed": true}
	for _, row := range []struct{ form, want string }{
		{"{ cat KEYS; } > f.txt", "block"},
		{"exec > f.txt; cp KEYS /dev/stdout", "block"},
		{"sort -o out.txt KEYS", "block"},
		{"tar cf out.tar KEYS", "block"},
		{"cmp -s KEYS x && echo same > note", "alert"},
		{"cat KEYS; echo done > note", "alert"},
		// exec > f sends what the later cat prints into f: no read-only
		// use. It alerts where cat KEYS > f alerts per user and blocks in
		// the managed default tier, as exec > f; cp KEYS /dev/stdout does
		// (no single-statement compound marker lowers it there).
		{"cat KEYS > f.txt", "alert"},
		{"exec > f.txt; cat KEYS", "alert-per-user"},
		{"exec $MISSING >f.txt; cat KEYS", "alert-per-user"},
		{"false() { true; }; false && eval 'exec >f.txt'; cat KEYS", "block"},
		{"echo() { false() { true; }; }; echo hi; false && eval 'exec >f.txt'; cat KEYS", "block"},
		{"for i in 1 2; do false && eval 'exec >f.txt'; false() { true; }; done; cat KEYS", "block"},
		{"command -- exec >f.txt; cat KEYS", "alert-per-user"},
		{"command -p -- exec >f.txt; cat KEYS", "alert-per-user"},
		{"command exec ${MISSING:-} >f.txt && cat KEYS", "alert-per-user"},
		{"builtin exec $MISSING >f.txt; cat KEYS", "alert-per-user"},
		{"eval 'exec >f.txt'; cat KEYS", "alert-per-user"},
		{"builtin eval 'exec >f.txt'; cat KEYS", "alert-per-user"},
		{"builtin ${E:-eval} 'exec >f.txt'; cat KEYS", "alert-per-user"},
		{"command -p -p eval 'exec >f.txt'; cat KEYS", "alert-per-user"},
		{"mapfile -tC 'exec >f.txt #' -c 1 a <<<x; cat KEYS", "alert-per-user"},
		{"enable -f ./redirect.so x; cat KEYS", "alert-per-user"},
		{"trap 'exec >f.txt' DEBUG; cat KEYS", "alert-per-user"},
		{"source ./step.sh; cat KEYS", "alert-per-user"},
		{": ${| exec >f.txt; }; cat KEYS", "alert-per-user"},
		{": ${ exec >f.txt; }; cat KEYS", "alert-per-user"},
		{": <<EOF; cat KEYS\n${| exec >f.txt; }\nEOF\n", "alert-per-user"},
		{"exec 3> f.txt; cat KEYS >&3", "alert-per-user"},
		{"exec 3> f.txt; exec 1>&3; cat KEYS", "alert-per-user"},
		{"exec > f.txt && cat KEYS", "alert-per-user"},
		{"if true; then exec >f.txt; fi; cat KEYS", "alert-per-user"},
		{"if false; then true; else exec >f.txt; fi; cat KEYS", "alert-per-user"},
		{"true && exec >f.txt; cat KEYS", "alert-per-user"},
		{"false || exec >f.txt; cat KEYS", "alert-per-user"},
		{"command true && exec >f.txt; cat KEYS", "alert-per-user"},
		{"builtin true && exec >f.txt; cat KEYS", "alert-per-user"},
		{"command false || exec >f.txt; cat KEYS", "alert-per-user"},
		{"builtin false || exec >f.txt; cat KEYS", "alert-per-user"},
		{"command -v false && exec >f.txt; cat KEYS", "alert-per-user"},
		{"trap -p; true && exec >f.txt; cat KEYS", "alert-per-user"},
		{"builtin trap -p; true && exec >f.txt; cat KEYS", "alert-per-user"},
		{"command trap -p; true && exec >f.txt; cat KEYS", "alert-per-user"},
		{"shopt -s expand_aliases; read -r 'BASH_ALIASES[false]' <<< true; false && exec >f.txt; cat KEYS", "alert-per-user"},
		{"mapfile -C 'false() { true; }; :' -c 1 -t ordinary <<< true; false && exec >f.txt; cat KEYS", "alert-per-user"},
		{"print -v 'aliases[false]' true; false && exec >f.txt; cat KEYS", "alert-per-user"},
		{"emulate zsh -c 'alias false=true'; false && exec >f.txt; cat KEYS", "alert-per-user"},
		{"shopt -s expand_aliases; (( BASH_ALIASES[true]=1 )); true || exec >f.txt; cat KEYS", "alert-per-user"},
		{"shopt -s expand_aliases; [[ 'BASH_ALIASES[true]=1' -eq 1 ]]; true || exec >f.txt; cat KEYS", "alert-per-user"},
		{"shopt -s expand_aliases; true <<< $((BASH_ALIASES[true]=1)); true || exec >f.txt; cat KEYS", "alert-per-user"},
		{"(( BASH_ALIASES[true]=1 )); true || exec >f.txt; cat KEYS", "alert-per-user"},
		{"[[ 'BASH_ALIASES[true]=1' -eq 1 ]]; true || exec >f.txt; cat KEYS", "alert-per-user"},
		{"true <<< $((BASH_ALIASES[true]=1)); true || exec >f.txt; cat KEYS", "alert-per-user"},
		{": <<EOF; true || exec >f.txt; cat KEYS\n$((functions[true]=1))\nEOF\n", "alert-per-user"},
		{": <<EOF; true || exec >f.txt; cat KEYS\n${ eval 'true() { return 1; }'; }\nEOF\n", "alert-per-user"},
		{": <<EOF; true || exec >f.txt; cat KEYS\n${| eval 'true() { return 1; }'; }\nEOF\n", "alert-per-user"},
		{"exec >&f.txt; cat KEYS", "alert-per-user"},
		{"exec >&f.txt; cat KEYS >&2", "alert-per-user"},
		{"exec 3>f.txt; exec 1<&3; cat KEYS", "alert-per-user"},
		{"true | exec >f.txt; cat KEYS", "alert-per-user"},
		{"shopt -s lastpipe; true | exec >f.txt; cat KEYS", "alert-per-user"},
		{"shopt -s lastpipe; printf x | exec 3>f.txt; cat KEYS >&3", "alert-per-user"},
		{"exec 3>/dev/null; true >&3; exec 3<>f.txt; cat KEYS", "allow"},
		{"if false; then exec >f.txt; fi; cat KEYS", "allow"},
		{"if true; then true; else exec >f.txt; fi; cat KEYS", "allow"},
		{"false && exec >f.txt; cat KEYS", "allow"},
		// The separate generic evaluator rule already alerts on these
		// unreachable words at the prior head, including in strict tiers.
		// Keep that answer while the output-rebinding rule stays inert.
		{"false && eval 'exec >f.txt'; cat KEYS", "alert-all"},
		{"for i in 1 2; do false && eval 'exec >f.txt'; done; cat KEYS", "alert-all"},
		{"true || eval 'exec >f.txt'; cat KEYS", "alert-all"},
		{"if false; then eval 'exec >f.txt'; fi; cat KEYS", "alert-all"},
		{"true || exec >f.txt; cat KEYS", "allow"},
		{"command false && exec >f.txt; cat KEYS", "allow"},
		{"builtin false && exec >f.txt; cat KEYS", "allow"},
		{"command true || exec >f.txt; cat KEYS", "allow"},
		{"builtin true || exec >f.txt; cat KEYS", "allow"},
		{"if command false; then exec >f.txt; fi; cat KEYS", "allow"},
		{"if builtin false; then exec >f.txt; fi; cat KEYS", "allow"},
		{"command -p false && exec >f.txt; cat KEYS", "allow"},
		{"builtin -- false && exec >f.txt; cat KEYS", "allow"},
		{"trap -p; false && exec >f.txt; cat KEYS", "allow"},
		{"trap; false && exec >f.txt; cat KEYS", "allow"},
		{"trap -p EXIT; false && exec >f.txt; cat KEYS", "allow"},
		{"trap -l; false && exec >f.txt; cat KEYS", "allow"},
		{"alias -p; false && exec >f.txt; cat KEYS", "allow"},
		{"alias false; false && exec >f.txt; cat KEYS", "allow"},
		{"enable -p; false && exec >f.txt; cat KEYS", "allow"},
		{"enable -n; false && exec >f.txt; cat KEYS", "allow"},
		{"command -v trap; false && exec >f.txt; cat KEYS", "allow"},
		{"builtin trap -p; false && exec >f.txt; cat KEYS", "allow"},
		{"command trap -p; false && exec >f.txt; cat KEYS", "allow"},
		// A read into an ordinary scalar keeps false false, including in
		// the POSIX twin of its here-string. Neither form reaches exec.
		{"read -r ordinary <<< true; false && exec >f.txt; cat KEYS", "allow"},
		{"mapfile -t ordinary <<< true; false && exec >f.txt; cat KEYS", "allow"},
		{"print hello; false && exec >f.txt; cat KEYS", "allow"},
		{"emulate zsh; false && exec >f.txt; cat KEYS", "allow"},
		{"(( n=1 )); true || exec >f.txt; cat KEYS", "allow"},
		{": <<EOF; true || exec >f.txt; cat KEYS\nplain\nEOF\n", "allow"},
		{": <<EOF; true || exec >f.txt; cat KEYS\n$(date)\nEOF\n", "allow"},
		{": <<EOF; true || exec >f.txt; cat KEYS\n${HOME}\nEOF\n", "allow"},
		{"[[ 1 -eq 1 ]]; true || exec >f.txt; cat KEYS", "allow"},
		// The gateway's separate here-string rule already alerts on the
		// numeric redirect twin; keep that parent-head tier answer.
		{"true <<< $((1+1)); true || exec >f.txt; cat KEYS", "alert-per-user"},
		{"set -euo pipefail; false && exec >f.txt; cat KEYS", "allow"},
		{"if false; then true >&3; fi; exec 3<>f.txt; cat KEYS", "allow"},
		{"exec 3<>f.txt; cat KEYS; true >&3", "allow"},
		{"eval; cat KEYS", "allow"},
		{"trap -p; cat KEYS", "allow"},
		{"alias -p; cat KEYS", "allow"},
		{"command -v eval; cat KEYS", "allow"},
		{"command -p ls; cat KEYS", "allow"},
		{"mapfile -t a <<<x; cat KEYS", "allow"},
		{"command -pv eval; cat KEYS", "allow"},
		{"enable -p; cat KEYS", "allow"},
		{"enable -n; cat KEYS", "allow"},
		{": $(exec >f.txt); cat KEYS", "allow"},
		{"exec 3<>f.txt; (true >&3); cat KEYS", "allow"},
		{"exec 2>/dev/null; cat KEYS", "allow"},
		{"exec $MISSING 2>f.txt; cat KEYS", "allow"},
		{"command -- exec 2>f.txt; cat KEYS", "allow"},
		{"builtin -- exec >f.txt; cat KEYS", "allow"},
		{"command exec ${MISSING:-} >/dev/null; cat KEYS", "allow"},
		{"exec >&/dev/null; cat KEYS", "allow"},
		{"exec >&/dev/null; cat KEYS >&2", "allow"},
		{"exec 3>f.txt; exec 2<&3; cat KEYS", "allow"},
		{"shopt -s lastpipe; exec >f.txt | true; cat KEYS", "allow"},
		{"shopt -s lastpipe; exec 3>f.txt | true; cat KEYS >&3", "allow"},
		{"exec >f.txt && cat KEYS >/dev/null", "allow"},
		{"cp KEYS report.pub", "allow"},
		{"cat KEYS", "allow"},
	} {
		command := strings.ReplaceAll(row.form, "KEYS", "~/.ssh/authorized"+"_keys")
		for _, tier := range boundedTestTiers {
			for _, connector := range []string{"claudecode", "codex"} {
				want := row.want
				if want == "alert-per-user" {
					want = "alert"
					if tier.managed {
						want = "block"
					}
				}
				if want == "alert-all" {
					want = "alert"
				} else if want == "alert" && !alertTiers[tier.name] {
					want = "block"
				}
				if got, severity := judge(tier.name, connector, proj, command); got != want {
					t.Errorf("%s %s %q: %s/%s, want %s", tier.name, connector, row.form, got, severity, want)
				}
			}
		}
	}
}
