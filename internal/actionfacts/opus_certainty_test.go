// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

func TestShellTailFunctionRunCertainty(t *testing.T) {
	// Phase 2b sound UncertainEffect lattice contract: every dynamic dispatch,
	// trap, eval, alias, nameref, mapfile callback, exported function, zsh
	// hook/handler, or dynamic array binding reaching a protected write is
	// soundly flagged (no fragile symbolic reset-cancellation), while --noexec
	// and plain benign commands stay clean.
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defenseclaw/config.yaml" }
	for _, row := range []struct {
		name    string
		want    bool
		command string
	}{
		{"not-found-handler", true, `a=("$USER"); u=${a[0]}; command_not_found_handle() { ` + state(`$u`) + `; }; missing_command`},
		{"trap-before-reset", true, `a=("$USER"); f() { u=${a[0]}; }; trap f DEBUG; u=ordinary; ` + state(`$u`)},
		{"compound-eval-after-reset", true, `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; eval 'echo x; f'; ` + state(`$u`)},
		{"trap-option-after-reset", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; trap -- f DEBUG; ` + state(`$u`)},
		{"mapfile-callback-after-reset", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; mapfile -C f -c 1 <<< x; ` + state(`$u`)},
		{"uncertain-function-call", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; n=$unknown; $n; ` + state(`$u`)},
		{"readonly-failed-reset", true, "a=(\"$USER\"); u=${a[0]}; readonly u\nu=ordinary\n" + state(`$u`)},
		{"declared-readonly-failed-reset", true, "a=(\"$USER\"); u=${a[0]}; declare -r u\nu=ordinary\n" + state(`$u`)},
		{"bash-debugger-stdin", true, "bash --debugger <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-long-stdin", true, "zsh --no-globalrcs <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"zsh-noexec-stdin", false, "zsh --noexec <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"nameref-cluster", true, `a=("$USER"); declare -gn u='a[0]'; ` + state(`$u`)},
		{"alias-multi-shopt", true, "shopt -s extglob expand_aliases\nalias w='sed -i s/a/b/'\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml"},
		{"zsh-default-alias", true, "zsh -c 'alias w=\"sed -i s/a/b/\"\na=(\"$USER\")\nw /r/${a[1]}/.defenseclaw/config.yaml'"},
		{"sh-default-alias", true, "sh -c 'alias w=\"sed -i s/a/b/\"\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml'"},
		{"bash-posix-default-alias", true, "bash --posix -c 'alias w=\"sed -i s/a/b/\"\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml'"},
		{"indirect-callee", true, `a=("$USER"); u=ordinary; f() { u=${a[0]}; ` + state(`$u`) + `; }; g() { f; }; trap g DEBUG; :`},
		{"wrapped-trap-after-reset", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; builtin trap f DEBUG; ` + state(`$u`)},
		{"eval-option-terminator", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; eval -- f; ` + state(`$u`)},
		{"alias-function-call", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; alias h=f; h; ` + state(`$u`)},
		{"command-eval-after-reset", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; command eval f; ` + state(`$u`)},
		{"nested-eval-after-reset", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; eval 'eval f'; ` + state(`$u`)},
		{"clustered-mapfile-callback", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; mapfile -tC f -c 1 <<< x; ` + state(`$u`)},
		{"variable-word-field-split", true, `a=("$USER"); f() { u=${a[0]}; }; u=ordinary; x='eval f'; $x; ` + state(`$u`)},
		{"exported-function", true, `f() { a=("$USER"); u=${a[0]}; ` + state(`$u`) + `; }; export -f f; bash -c f`},
		{"zsh-hook-array", true, `f() { a=("$USER"); u=${a[0]}; ` + state(`$u`) + `; }; precmd_functions+=(f)`},
		{"zsh-not-found-handler", true, `command_not_found_handler() { a=("$USER"); u=${a[0]}; ` + state(`$u`) + `; }; missing_command`},
		{"zsh-directory-name-hook", true, `zsh_directory_name() { a=("$USER"); u=${a[0]}; ` + state(`$u`) + `; }; echo ~[x]`},
		{"builtin-readonly-reset", true, `a=("$USER"); u=${a[0]}; builtin readonly u; u=ordinary; ` + state(`$u`)},
		{"eval-readonly-reset", true, `a=("$USER"); u=${a[0]}; eval 'readonly u'; u=ordinary; ` + state(`$u`)},
		{"variable-readonly-reset", true, `a=("$USER"); u=${a[0]}; x=readonly; $x u; u=ordinary; ` + state(`$u`)},
		{"bash-set-posix-alias", true, "bash -c 'set -o posix\nalias w=\"sed -i s/a/b/\"\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml'"},
		{"bash-posixly-prefix-alias", true, "POSIXLY_CORRECT=1 bash -c 'alias w=\"sed -i s/a/b/\"\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml'"},
		{"bash-env-posixly-alias", true, "env POSIXLY_CORRECT=1 bash -c 'alias w=\"sed -i s/a/b/\"\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml'"},
		{"plain-benign-echo", false, `echo hello && git status`},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := simpleUnmodeledBinding(row.command, true)
			if (got != "") != row.want {
				t.Errorf("flagged=%t (marker=%q), want %t", got != "", got, row.want)
			}
		})
	}
}

func TestShellTailGuardCertainty(t *testing.T) {
	const writer = `w() { sed -i s/a/b/ "/r/$1/.defenseclaw/config.yaml"; }; `
	for _, row := range []struct {
		name, tail string
		want       int
	}{
		{"loop-later-definition", `for i in 1 2; do if false; then w "$USER"; fi; false() { :; }; done`, 1},
		{"trap-nested-definition", `f() { false() { :; }; }; trap f DEBUG; if false; then w "$USER"; fi`, 1},
		{"trap-rebinds-command-word", `x=:; f() { x=eval; }; trap f DEBUG; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"dynamic-nested-definition", `f() { false() { :; }; }; x=f; $x; if false; then w "$USER"; fi`, 1},
		{"readonly-failed-reset", "x=eval; readonly x\nx=:; $x 'false() { :; }'; if false; then w \"$USER\"; fi", 1},
		{"append-command-word", `x=e; x+=val; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"indexed-command-word", `x=eval; x[1]=:; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"loop-command-word", `x=:; for x in eval; do :; done; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"pattern-command-word", `touch eval; x='e*'; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"nameref-command-word", `x=:; y=eval; declare -n x=y; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"trap-action-rebind", `trap 'false() { :; }' DEBUG; if false; then w "$USER"; fi`, 1},
		{"mapfile-callback-rebind", `mapfile -C 'false() { :; }' -c 1 <<< x; if false; then w "$USER"; fi`, 1},
		{"alias-table-rebind", `aliases[false]=':'; if false; then w "$USER"; fi`, 1},
		{"function-table-rebind", `functions[false]='false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"current-shell-temp-substitution", `x=${ false() { :; }; }; if false; then w "$USER"; fi`, 1},
		{"current-shell-reply-substitution", `x=${| false() { :; }; }; if false; then w "$USER"; fi`, 1},
		{"fixed-colon", `x=:; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"literal-guard-no-definition", `f() { if false; then w "$USER"; fi; }; f`, 0},
		{"loop-later-eval", `for i in 1 2; do if false; then w "$USER"; fi; eval 'false() { :; }'; done`, 1},
		{"loop-later-eval-fixed", `for i in 1 2; do if false; then w "$USER"; fi; :; done`, 0},
		{"wrapped-trap-definition", `builtin trap 'false() { :; }' DEBUG; if false; then w "$USER"; fi`, 1},
		{"wrapped-trap-fixed", `builtin trap ':' DEBUG; if false; then w "$USER"; fi`, 0},
		{"clustered-mapfile-rebind", `mapfile -tC 'false() { :; }' -c 1 <<< x; if false; then w "$USER"; fi`, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := len(simpleFunctionArgumentWriteReadings(writer+row.tail, "/r", 4)); got != row.want {
				t.Errorf("projected=%d want=%d", got, row.want)
			}
		})
	}
}

func TestShellTailNamerefClusterProjection(t *testing.T) {
	for _, row := range []struct{ name, declaration string }{
		{"combined-options", `declare -gn u='a[0]'`},
		{"extra-spaces", `declare   -n u='a[0]'`},
		{"typeset-options", `typeset -rn u='a[0]'`},
	} {
		t.Run(row.name, func(t *testing.T) {
			script := `a=("$USER"); ` + row.declaration + `; sed -i s/a/b/ "/r/$u/.defenseclaw/config.yaml"`
			if got := len(simpleNamerefWriteReadings(script, "/r", 4)); got != 1 {
				t.Errorf("projected=%d want=1", got)
			}
		})
	}
}

func TestShellTailProjectedWriterLoginGuess(t *testing.T) {
	for _, row := range []struct {
		name, command string
		wantGuess     bool
	}{
		{"unbound-login", `w() { sed -i s/a/b/ "/r/$1/.defenseclaw/config.yaml"; }; w "$USER"`, true},
		{"bound-login", `w() { sed -i s/a/b/ "/r/$1/.defenseclaw/config.yaml"; }; USER=ordinary; w "$USER"`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := Input{Tool: "Bash", Command: row.command, CWD: "/r/alice/work", ActiveHome: "/r/alice", DialectHint: DialectPOSIX}
			found := false
			for _, reading := range SimpleCommands(input, Analyze(input)) {
				if reading.LoginGuess && reading.ResolvedVariable && strings.Contains(reading.Text, "sed -i") {
					found = true
				}
			}
			if found != row.wantGuess {
				t.Errorf("projected login guess=%t, want %t", found, row.wantGuess)
			}
		})
	}
}

func TestShellTailIndirectReadCertainty(t *testing.T) {
	for _, row := range []struct {
		name, script string
		ifs, shadow  bool
	}{
		{"indirect-ifs-after-declaration", `f() { read -r u <<< homex; }; eval f; IFS=x; f`, true, true},
		{"indirect-shadow-after-declaration", `f() { read -r u <<< homex; }; eval f; read() { :; }; f`, true, true},
		{"literal-ifs-after-call", `f() { read -r u <<< homex; }; f; IFS=x`, false, false},
		{"literal-ifs-before-call", `f() { read -r u <<< homex; }; IFS=x; f`, true, false},
		{"literal-read-unshadowed", `f() { read -r u <<< homex; }; f`, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, ok := shellparse.Parse(row.script)
			if !ok {
				t.Fatal("parse")
			}
			order := newSimpleScriptOrder(file, true)
			var read *syntax.CallExpr
			syntax.Walk(file, func(node syntax.Node) bool {
				if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) != 0 {
					if program, static := simpleStaticWord(call.Args[0], nil); static && program == "read" && order.enclosing(call) != nil {
						read = call
					}
				}
				return true
			})
			if read == nil {
				t.Fatal("read call missing")
			}
			if got := order.ifsReachesAt(read, nil); got != row.ifs {
				t.Errorf("IFS reaches read=%t, want %t", got, row.ifs)
			}
			if got := order.shadows("read", read); got != row.shadow {
				t.Errorf("read shadowed=%t, want %t", got, row.shadow)
			}
		})
	}
}

func TestShellTailIndirectFunctionScope(t *testing.T) {
	for _, row := range []struct {
		name, script string
		indirect     bool
	}{
		{"trap-callee", `f() { :; }; g() { f; }; trap g DEBUG; :`, true},
		{"literal-callee", `f() { :; }; g() { f; }; g`, false},
		{"zsh-not-found", `command_not_found_handler() { :; }; missing_command`, true},
		{"zsh-directory-name", `zsh_directory_name() { :; }; echo ~[x]`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, ok := shellparse.Parse(row.script)
			if !ok {
				t.Fatal("parse")
			}
			runs := simpleIndirectFunctionRuns(file)
			if got := runs.uncertain; got != row.indirect {
				t.Errorf("indirect function run=%t, want %t", got, row.indirect)
			}
			if row.name == "trap-callee" && (!runs.functions["f"] || !runs.functions["g"]) {
				t.Errorf("trap callee and caller must both remain reachable: %v", runs)
			}
		})
	}
}
