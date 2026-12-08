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
		{"indexed-then-fixed-printf-name", `f() { :; }; x='a[$(f)]'; a[x]=1; printf -v y 1`, true},
		{"completion-then-expanded-printf-format", `f() { :; }; compgen -F f; printf x"$y"`, true},
		{"integer-read-target", `f() { :; }; declare -i n; read -r n <<< 'a[$(f)]'`, true},
		{"integer-for-target", `f() { :; }; declare -i n; for n in 'a[$(f)]'; do :; done`, true},
		{"integer-array-target", `f() { :; }; declare -ai a; a=('b[$(f)]')`, true},
		{"integer-dynamic-option", `f() { :; }; x='a[$(f)]'; o=-i; declare $o n; n=x`, true},
		{"indirect-parameter-expansion", `f() { :; }; x='a[$(f)]'; : "${!x}"`, true},
		{"nameref-dynamic-target", `f() { :; }; declare -n r='a[$(f)]'; r=1`, true},
		{"read-subscript-name", `f() { :; }; read 'a[$(f)]' <<< 1`, true},
		{"test-negated-v-subscript", `f() { :; }; x='a[$(f)]'; test ! -v a[x]`, true},
		{"test-combined-v-subscript", `f() { :; }; x='a[$(f)]'; [ 1 -a -v a[x] ]`, true},
		{"doublebracket-negated-v-subscript", `f() { :; }; x='a[$(f)]'; [[ ! -v a[x] ]]`, true},
		{"indirect-array-keys-twin", `f() { :; }; a=(1); for k in "${!a[@]}"; do :; done`, false},
		{"indirect-prefix-names-twin", `f() { :; }; : "${!BASH*}"`, false},
		{"dynamic-read-subscript-name", `f() { :; }; x='a[$(f)]'; read "$x" <<< 1`, true},
		{"dynamic-test-v-subscript-name", `f() { :; }; x='a[$(f)]'; test -v "$x"`, true},
		{"dynamic-nameref-target", `f() { :; }; x='a[$(f)]'; declare -n r="$x"; r=1`, true},
		{"nameref-dynamic-option", `f() { :; }; o=-n; declare $o r='a[$(f)]'; r=1`, true},
		{"integer-printf-target", `f() { :; }; declare -i n; printf -v n 'a[$(f)]'`, true},
		{"integer-mapfile-target", `f() { :; }; declare -ai a; mapfile -t a <<< 'b[$(f)]'`, true},
		{"integer-readarray-target", `f() { :; }; declare -ai a; readarray -t a <<< 'b[$(f)]'`, true},
		{"nameref-integer-assignment", `f() { :; }; declare -i n; declare -n r=n; r='a[$(f)]'`, true},
		{"nameref-integer-read", `f() { :; }; declare -i n; declare -n r=n; read r <<< 'a[$(f)]'`, true},
		{"nameref-integer-printf", `f() { :; }; declare -i n; declare -n r=n; printf -v r 'a[$(f)]'`, true},
		{"nameref-target-assignment", `f() { :; }; declare -n r; r='a[$(f)]'; r=1`, true},
		{"integer-read-array-option", `f() { :; }; declare -ai a; read -a a <<< 'b[$(f)]'`, true},
		{"integer-read-element", `f() { :; }; declare -ai a; read 'a[0]' <<< 'b[$(f)]'`, true},
		{"nameref-integer-element", `f() { :; }; declare -ai a; declare -n r='a[0]'; r='b[$(f)]'`, true},
		{"unbound-nameref-read-target", `f() { :; }; declare -n r; read r <<< 'a[$(f)]'; r=1`, true},
		{"unbound-nameref-printf-target", `f() { :; }; declare -n r; printf -v r 'a[$(f)]'; r=1`, true},
		{"unbound-nameref-integer-target", `f() { :; }; declare -i n; declare -n r; r=n; r='1+a[$(f)]'`, true},
		{"unbound-nameref-integer-variable", `f() { :; }; x='a[$(f)]'; declare -i n; declare -n r; r=n; r=x`, true},
		{"read-dynamic-prompt-twin", `f() { :; }; prompt='a[$(f)]'; read -r -p "$prompt" ans <<< x`, false},
		{"read-attached-prompt-twin", `f() { :; }; prompt=hello; read -r -p"$prompt" ans <<< x`, false},
		{"integer-implicit-for-args", `f() { :; }; declare -i n; set -- 'a[$(f)]'; for n; do :; done`, true},
		{"nameref-implicit-for-args", `f() { :; }; declare -n r; set -- 'a[$(f)]'; for r; do r=1; done`, true},
		{"integer-explicit-empty-for-twin", `f() { :; }; declare -i n; set -- 'a[$(f)]'; for n in; do :; done`, false},
		{"nameref-loop-integer-target", `f() { :; }; x='a[$(f)]'; declare -i n; declare -n r=m; for r in n; do r=x; done`, true},
		{"unbound-nameref-loop-integer-target", `f() { :; }; x='a[$(f)]'; declare -i n; declare -n r; for r in n; do r=x; done`, true},
		{"nameref-loop-ordinary-twin", `f() { :; }; declare -n r; for r in m; do r=1; done`, false},
		{"read-attached-array-option", `f() { :; }; declare -ai a; o=aa; read -r"$o" <<< 'b[$(f)]'`, true},
		{"read-dynamic-option-prefix", `f() { :; }; declare -ai a; o=aa; read -"$o" <<< 'b[$(f)]'`, true},
		{"read-split-name-operand", `f() { :; }; x=' a[$(f)]'; read -r$x <<< 1`, true},
		{"read-many-name-operands", `f() { :; }; set -- '' 'a[$(f)]'; read -r"$@" <<< 1`, true},
		{"nameref-declaration-rebound", `f() { :; }; declare -i n; declare -n r=n; r='a[$(f)]'; declare -n r=m`, true},
		{"quoted-nameref-declaration", `f() { :; }; declare -n 'r=a[$(f)]'; r=1`, true},
		{"quoted-integer-declaration-value", `f() { :; }; declare -i 'n=a[$(f)]'`, true},
		{"quoted-integer-declaration-name", `f() { :; }; declare -i 'n'; n='a[$(f)]'`, true},
		{"quoted-unbound-nameref", `f() { :; }; declare -n 'r'; r='a[$(f)]'; r=1`, true},
		{"select-integer-reply", `f() { :; }; declare -i REPLY; select x in y; do break; done <<< 'a[$(f)]'`, true},
		{"test-split-option-name", `f() { :; }; v='-v a[$(f)]'; test $v`, true},
		{"test-split-attached-name", `f() { :; }; x=' a[$(f)]'; test -v$x`, true},
		{"getopts-double-dash-integer", `f() { :; }; x='a[$(f)]'; declare -i n; getopts -- x n -x`, true},
		{"integer-default-expansion", `f() { :; }; declare -i n; : "${n:='a[$(f)]'}"`, true},
		{"nameref-integer-numeric-twin", `f() { :; }; declare -i n; declare -n r=n; r=1`, false},
		{"indirect-special-param-twin", `f() { :; }; echo "${!#}"`, false},
		{"quoted-declare-existing-integer", `f() { :; }; declare -i n; declare 'n=a[$(f)]'`, true},
		{"quoted-export-existing-integer", `f() { :; }; declare -i n; export 'n=a[$(f)]'`, true},
		{"quoted-readonly-existing-integer", `f() { :; }; declare -i n; x='a[$(f)]'; readonly "n=$x"`, true},
		{"quoted-declare-existing-nameref", `f() { :; }; declare -n r; declare 'r=a[$(f)]'; r=1`, true},
		{"read-attached-array-before-prompt", `f() { :; }; declare -ai p; e=; read -ap"$e" <<< 'b[$(f)]'`, true},
		{"nameref-default-expansion", `f() { :; }; declare -n r; : ${r:='a[$(f)]'}; r=1`, true},
		{"test-special-status-twin", `f() { :; }; [ $? -eq 0 ]`, false},
		{"test-special-count-twin", `f() { :; }; [ $# -gt 0 ]`, false},
		{"indirect-special-integer-value", `f() { :; }; declare -i n; set -- 'a[$(f)]'; n=${!#}`, true},
		{"special-modifier-test-name", `f() { :; }; x='a[$(f)]'; [ ${#:+-v a[x]} ]`, true},
		{"nameref-reverse-integer-attribute", `f() { :; }; x='a[$(f)]'; declare -n r=n; declare -i r; n=x`, true},
		{"quoted-indexed-declaration", `f() { :; }; declare 'a[$(f)]=1'`, true},
		{"quoted-indexed-declaration-variable", `f() { :; }; x='a[$(f)]'; declare 'a[x]=1'`, true},
		{"quoted-indexed-declaration-fixed-twin", `f() { :; }; declare 'a[0]=1'`, false},
		{"quoted-indexed-integer-value", `f() { :; }; declare -ai a; declare 'a[0]=b[$(f)]'`, true},
		{"quoted-indexed-integer-variable", `f() { :; }; x='b[$(f)]'; declare -ai a; declare 'a[0]=x'`, true},
		{"quoted-indexed-integer-expression", `f() { :; }; x='b[$(f)]'; declare -ai a; declare 'a[0]=1+x'`, true},
		{"quoted-indexed-append-name", `f() { :; }; x='b[$(f)]'; declare 'a[x]+=1'`, true},
		{"quoted-indexed-append-integer-value", `f() { :; }; x='b[$(f)]'; declare -ai a; declare 'a[0]+=x'`, true},
		{"quoted-scalar-append-integer-value", `f() { :; }; x='b[$(f)]'; declare -i a; declare 'a+=x'`, true},
		{"quoted-indexed-equals-subscript", `f() { :; }; declare 'a[$(f)==1]=1'`, true},
		{"quoted-indexed-equals-variable-subscript", `f() { :; }; x='b[$(f)]'; declare 'a[x==1]=1'`, true},
		{"quoted-indexed-append-inside-subscript", `f() { :; }; x='b[$(f)]'; declare 'a[i+=x]=1'`, true},
		{"quoted-indexed-escaped-close", `f() { :; }; declare 'a[$(f)\]]=1'`, true},
		{"quoted-indexed-escaped-close-early-equals", `f() { :; }; declare 'a[0\]=$(f)]=1'`, true},
		{"quoted-indexed-escaped-close-early-append", `f() { :; }; declare 'a[0\]+=$(f)]=1'`, true},
		{"quoted-indexed-escaped-close-early-fixed-twin", `f() { :; }; declare 'a[0\]=1]=1'`, false},
		{"quoted-indexed-quoted-open", `f() { :; }; declare 'a["["$(f)]=1'`, true},
		{"quoted-indexed-fixed-quoted-close-twin", `f() { :; }; declare 'a[0"]"]=1'`, false},
		{"quoted-indexed-quoted-numeric-integer", `f() { :; }; x='b[$(f)]'; declare -ai a; declare 'a["0"]=x'`, true},
		{"quoted-indexed-quoted-numeric-integer-same", `f() { :; }; x='b[$(f)]'; declare -ai 'a["0"]=x'`, true},
		{"quoted-indexed-quoted-numeric-fixed-twin", `f() { :; }; declare -ai a; declare 'a["0"]=1'`, false},
		{"quoted-scalar-same-declaration-integer", `f() { :; }; x='b[$(f)]'; declare -i 'a+=x'`, true},
		{"quoted-indexed-same-declaration-integer", `f() { :; }; x='b[$(f)]'; declare -ai 'a[0]=x'`, true},
		{"quoted-indexed-same-declaration-append-integer", `f() { :; }; x='b[$(f)]'; declare -ai 'a[0]+=x'`, true},
		{"quoted-indexed-ordinary-value-twin", `f() { :; }; declare -a a; declare 'a[0]=b[$(f)]'`, false},
		{"quoted-indexed-ordinary-variable-twin", `f() { :; }; x='b[$(f)]'; declare -a a; declare 'a[0]=x'`, false},
		{"quoted-indexed-integer-fixed-twin", `f() { :; }; declare -ai a; declare 'a[0]=1'`, false},
		{"quoted-indexed-append-fixed-twin", `f() { :; }; declare -ai a; declare 'a[0]+=1'`, false},
		{"quoted-indexed-same-declaration-fixed-twin", `f() { :; }; declare -ai 'a[0]+=1'`, false},
		{"integer-read-default-reply", `f() { :; }; declare -i REPLY; read <<< 'a[$(f)]'`, true},
		{"integer-mapfile-default", `f() { :; }; declare -ai MAPFILE; mapfile -t <<< 'b[$(f)]'`, true},
		{"integer-getopts-optarg", `f() { :; }; declare -i OPTARG; getopts a: o -a 'b[$(f)]'`, true},
		{"dynamic-test-operator", `f() { :; }; x='a[$(f)]'; o=-v; test "$o" a[x]`, true},
		{"nameref-loop-target", `f() { :; }; declare -n r; for r in 'a[$(f)]'; do r=1; done`, true},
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
	for _, row := range []struct {
		name, command string
		want          bool
	}{
		{"source-no-declaration", `a=("$USER"); u=${a[0]}; u=ordinary; source helper.sh; ` + state(`$u`), true},
		{"variable-word-no-declaration", `a=("$USER"); u=${a[0]}; u=ordinary; cmd=$unknown; $cmd; ` + state(`$u`), true},
		{"nested-wrapper-readonly", `a=("$USER"); u=${a[0]}; command builtin readonly u; u=ordinary; ` + state(`$u`), true},
		{"let-text-before-reset", `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; x='a[$(f)]'; let x; u=ordinary; f`, true},
		{"static-ordinary-twin", `a=(ordinary x); u=${a[0]}; :; ` + state(`$u`), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := simpleUnmodeledBinding(row.command, true)
			if (got != "") != row.want {
				t.Errorf("flagged=%t (marker=%q), want %t", got != "", got, row.want)
			}
		})
	}
}
