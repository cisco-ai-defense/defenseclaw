// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

func TestShellTailOpus6IndirectRuns(t *testing.T) {
	for _, row := range []struct {
		name, script string
		want         bool
	}{
		{"nested-command-builtin-eval", `f() { :; }; command builtin eval f`, true},
		{"nested-builtin-command-trap", `f() { :; }; builtin command trap f DEBUG`, true},
		{"nested-command-export-function", `f() { :; }; command builtin export -f f; bash -c f`, true},
		{"zsh-noglob-eval", `f() { :; }; noglob eval f`, true},
		{"bash-alias-table", `f() { :; }; BASH_ALIASES[h]=f; h`, true},
		{"zsh-global-alias-table", `f() { :; }; galiases[h]=f; h`, true},
		{"zsh-suffix-alias-table", `f() { :; }; saliases[h]=f; h`, true},
		{"zsh-add-hook", `f() { :; }; autoload -Uz add-zsh-hook; add-zsh-hook chpwd f`, true},
		{"zsh-emulate-command", `f() { :; }; emulate -L zsh -c f`, true},
		{"trace-prompt-text", `f() { :; }; PS4='$(f)'; set -x; :`, true},
		{"zsh-prompt-text", `f() { :; }; PROMPT='$(f)'; setopt prompt_subst`, true},
		{"arithmetic-variable-text", `f() { :; }; x='$(f)'; ((x))`, true},
		{"let-variable-text", `f() { :; }; x='a[$(f)]'; let x`, true},
		{"command-let-variable-text", `f() { :; }; x='a[$(f)]'; command let x`, true},
		{"numeric-test-variable-text", `f() { :; }; x='a[$(f)]'; [[ x -eq 0 ]]`, true},
		{"c-style-loop-variable-text", `f() { :; }; x='a[$(f)]'; for (( ; x; )); do break; done`, true},
		{"completion-function-callback", `f() { :; }; compgen -F f`, true},
		{"completion-wordlist-text", `f() { :; }; compgen -W '$(f)' w`, true},
		{"completion-wordlist-attached", `f() { :; }; compgen -W'$(f)' w`, true},
		{"completion-wordlist-combined", `f() { :; }; compgen -bW '$(f)' w`, true},
		{"zsh-print-prompt-text", `f() { :; }; x='$(f)'; print -P "$x"`, true},
		{"dynamic-printf-name", `f() { :; }; x='a[$(f)]'; printf -v "$x" 1`, true},
		{"dynamic-printf-attached-name", `f() { :; }; x='a[$(f)]'; printf -v"$x" 1`, true},
		{"static-printf-attached-text", `f() { :; }; printf -v'a[$(f)]' 1`, true},
		{"command-double-dash-eval", `f() { :; }; command -- eval f`, true},
		{"builtin-double-dash-eval", `f() { :; }; builtin -- eval f`, true},
		{"command-path-double-dash-eval", `f() { :; }; command -p -- eval f`, true},
		{"command-double-dash-fixed-twin", `f() { :; }; command -- true`, false},
		{"builtin-double-dash-fixed-twin", `f() { :; }; builtin -- true`, false},
		{"command-path-double-dash-fixed-twin", `f() { :; }; command -p -- true`, false},
		{"indexed-assignment-arithmetic", `f() { :; }; x='a[$(f)]'; a[x]=1`, true},
		{"indexed-expansion-arithmetic", `f() { :; }; x='a[$(f)]'; : "${a[x]}"`, true},
		{"substring-offset-arithmetic", `f() { :; }; x='a[$(f)]'; : "${s:x}"`, true},
		{"integer-assignment-arithmetic", `f() { :; }; x='a[$(f)]'; declare -i n; n=x`, true},
		{"test-v-index-arithmetic", `f() { :; }; x='a[$(f)]'; [[ -v a[x] ]]`, true},
		{"test-builtin-v-index-arithmetic", `f() { :; }; x='a[$(f)]'; test -v a[x]`, true},
		{"prompt-transform-text", `f() { :; }; x='$(f)'; : "${x@P}"`, true},
		{"unset-index-text", `f() { :; }; unset 'a[$(f)]'`, true},
		{"indexed-fixed-twin", `f() { :; }; a[0]=1; : "${a[0]}"`, false},
		{"prompt-transform-fixed-twin-conservative", `f() { :; }; x=safe; : "${x@P}"`, true},
		{"unset-index-fixed-twin", `f() { :; }; unset 'a[0]'`, false},
		{"command-lookup-twin", `f() { :; }; command -v jq`, false},
		{"numeric-test-fixed-twin-conservative", `f() { :; }; x=1; [[ x -eq 0 ]]`, true},
		{"numeric-test-read-rebind", `f() { :; }; x=1; read -r x <<< 'a[$(f)]'; [[ x -eq 0 ]]`, true},
		{"c-style-loop-fixed-twin-conservative", `f() { :; }; x=1; for (( ; x; )); do break; done`, true},
		{"fixed-trace-prompt-twin", `f() { :; }; PS4='+'; set -x; :`, false},
		{"fixed-arithmetic-twin", `f() { :; }; ((1+1))`, false},
		{"declaration-flag-after-name", `f() { :; }; declare IFS=x -f; f`, false},
		{"literal-call-twin", `f() { :; }; f`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, ok := shellparse.Parse(row.script)
			if !ok {
				t.Fatal("parse")
			}
			if got := simpleIndirectFunctionRuns(file).functions["f"]; got != row.want {
				t.Errorf("indirect function=%t, want %t", got, row.want)
			}
		})
	}
}

func TestShellTailOpus6GuardRuns(t *testing.T) {
	const writer = `w() { sed -i s/a/b/ "/r/$1/.defenseclaw/config.yaml"; }; `
	for _, row := range []struct {
		name, tail string
		want       int
	}{
		{"nonrecursive-twin", `f() { if false; then w "$USER"; fi; false() { :; }; }; f`, 0},
		{"nested-wrapper-trap", `command builtin trap 'false() { :; }' DEBUG; if false; then w "$USER"; fi`, 1},
		{"nested-wrapper-trap-twin", `command builtin trap ':' DEBUG; if false; then w "$USER"; fi`, 0},
		{"zsh-emulate-rebind", `emulate zsh -c 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"zsh-emulate-callee-rebind", `g() { false() { :; }; }; emulate zsh -c g; if false; then w "$USER"; fi`, 1},
		{"zsh-emulate-fixed-twin", `emulate zsh -c ':'; if false; then w "$USER"; fi`, 0},
		{"compgen-function-rebind", `g() { false() { :; }; }; compgen -F g; if false; then w "$USER"; fi`, 1},
		{"compgen-wordlist-twin", `compgen -W x w; if false; then w "$USER"; fi`, 0},
		{"zsh-autoload-guard-uncertain", `autoload false; if false; then w "$USER"; fi`, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := len(simpleFunctionArgumentWriteReadings(writer+row.tail, "/r", 4)); got != row.want {
				t.Errorf("projected=%d, want %d", got, row.want)
			}
		})
	}
}

func TestShellTailOpus6RecursiveGuard(t *testing.T) {
	for _, row := range []struct {
		name, script string
		want         bool
	}{
		{"self-recursive-rebind", `f() { if false; then :; fi; false() { :; }; f; }; f`, true},
		{"recursive-callee-rebind", `g() { if false; then :; fi; }; f() { g; false() { :; }; f; }; f`, true},
		{"mutual-recursive-callee-rebind", `g() { if false; then :; fi; }; f() { g; false() { :; }; h; }; h() { f; }; f`, true},
		{"nested-recursive-callee-rebind", `f() { g() { if false; then :; fi; }; g; false() { :; }; f; }; f`, true},
		{"nested-nonrecursive-twin", `f() { g() { if false; then :; fi; }; g; false() { :; }; }; f`, false},
		{"loop-calls-guard-function", `g() { if false; then :; fi; }; for i in 1 2; do g; false() { :; }; done`, true},
		{"nonrecursive-twin", `f() { if false; then :; fi; false() { :; }; }; f`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, ok := shellparse.Parse(row.script)
			if !ok {
				t.Fatal("parse")
			}
			order := newSimpleScriptOrder(file, true)
			var guard *syntax.Stmt
			syntax.Walk(file, func(node syntax.Node) bool {
				if stmt, ok := node.(*syntax.Stmt); ok && guard == nil {
					if program, status := simpleLiteralStatus(stmt); program == "false" && status == 1 {
						guard = stmt
					}
				}
				return true
			})
			if guard == nil {
				t.Fatal("guard missing")
			}
			if got := order.guardReboundBefore(file, "false", guard); got != row.want {
				t.Errorf("rebound=%t, want %t", got, row.want)
			}
		})
	}
}

func TestShellTailOpus6WholeCallCertainty(t *testing.T) {
	for _, row := range []struct {
		name, script       string
		ifs, shadow, exact bool
	}{
		{"source-without-function", `source helper.sh; read -r u <<< x:y`, true, true, false},
		{"variable-word-without-function", `x=$unknown; $x; read -r u <<< x:y`, true, true, false},
		{"trap-function-sets-ifs", `f() { IFS=:; }; trap f DEBUG; read -r u <<< x:y`, true, true, false},
		{"trap-function-shadows-read", `f() { read() { :; }; }; trap f DEBUG; read -r u <<< x:y`, true, true, false},
		{"indirect-ifs-set-reset", `f() { read -r u <<< x:y; }; eval ':'; IFS=:; IFS=,; f`, true, true, false},
		{"literal-call-twin", `f() { read -r u <<< x:y; }; f`, false, false, true},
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
					if program, static := simpleStaticWord(call.Args[0], nil); static && program == "read" {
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
			if got := order.shadowsAt("read", read, nil); got != row.shadow {
				t.Errorf("read shadowed=%t, want %t", got, row.shadow)
			}
			if _, exact := order.fullIFS(read); exact != row.exact {
				t.Errorf("IFS exact=%t, want %t", exact, row.exact)
			}
		})
	}
}

func TestShellTailOpus6ResetCertainty(t *testing.T) {
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defenseclaw/config.yaml" }
	for _, row := range []struct{ name, command, want string }{
		{"source-no-declaration", `a=("$USER"); u=${a[0]}; u=ordinary; source helper.sh; ` + state(`$u`), "T9"},
		{"variable-word-no-declaration", `a=("$USER"); u=${a[0]}; u=ordinary; cmd=$unknown; $cmd; ` + state(`$u`), "T9"},
		{"nested-wrapper-readonly", `a=("$USER"); u=${a[0]}; command builtin readonly u; u=ordinary; ` + state(`$u`), "T9"},
		{"let-text-before-reset", `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; x='a[$(f)]'; let x; u=ordinary; f`, "T9"},
		{"literal-fixed-twin", `a=("$USER"); u=${a[0]}; u=ordinary; :; ` + state(`$u`), ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := simpleUnmodeledBinding(row.command, true); got != row.want {
				t.Errorf("marker=%q, want %q", got, row.want)
			}
		})
	}
}
