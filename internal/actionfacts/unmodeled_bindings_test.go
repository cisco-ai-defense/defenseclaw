// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"encoding/json"
	"testing"
)

// The unmodeled-binding detectors T1 to T8 (unmodeled_bindings.go): each
// marks a form the walk does not model when its binding reaches a write
// target, and only then.
func TestSimpleUnmodeledBinding(t *testing.T) {
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defense" + "claw/config.yaml" }
	statePath := func(word string) string { return "/r/" + word + "/.defense" + "claw/config.yaml" }
	for _, row := range []struct{ want, command string }{
		{"T1", `zsh -c 'setopt shwordsplit; X="x $USER"; for u in $X; do ` + state(`$u`) + `; done'`},
		{"T1", `zsh -c 'setopt shwordsplit; X="a b"; for u in $X; do echo m >> "$u.txt"; done'`},
		{"", `zsh -c 'setopt shwordsplit; X="x $USER"; for u in $X; do echo $u; done'`},
		{"T2", `bash -O lastpipe -c 'echo $USER | read u; ` + state(`$u`) + `'`},
		{"T2", `BASHOPTS=lastpipe bash -c 'echo $USER | read u; ` + state(`$u`) + `'`},
		{"T2", `ksh -c 'echo $USER | read u; ` + state(`$u`) + `'`},
		{"T2", `shopt -s "lastpipe"; echo $USER | read u; ` + state(`$u`)},
		{"", `bash -O lastpipe -c 'echo $USER | read u; echo $u'`},
		{"T3", `echo $USER | cat | read u; ` + state(`$u`)},
		{"T3", `echo $USER |& read u; ` + state(`$u`)},
		{"", `echo $USER | cat | read u; echo $u`},
		{"T9", `zsh -c 'a=("$USER" x); ` + state(`${a[1]}`) + `'`},
		{"", `zsh -c 'a=("$USER" x); echo ${a[1]}'`},
		{"T5", `mapfile -t a <<< ordinary; a[0+0]=$USER; ` + state(`${a[0]}`)},
		{"T5", `mapfile -t -C cb a <<< ordinary; ` + state(`${a[0]}`)},
		{"T5", `mapfile -t a <<< ordinary; declare a[0]=$USER; ` + state(`${a[0]}`)},
		{"", `mapfile -t a <<< ordinary; a[0+0]=$USER; echo ${a[0]}`},
		{"T6", `OPT=$(cat opt.txt); printf "$OPT" u %s "$USER"; ` + state(`$u`)},
		{"", `printf "$OPT" u %s "$USER"; ` + state(`$u`)},
		{"", `printf "$X" a; echo x > $HOME/proj/build.log`},
		{"", `printf "$OPT" u %s "$USER"; echo $u`},
		{"", `o=-v; printf $o u %s "$USER"; ` + state(`$u`)},
		{"", `printf "$fmt" >> "$f"`},
		{"T7", `builtin read u <<< "$USER"; ` + state(`$u`)},
		{"T7", `command mapfile -t a <<< "$USER"; ` + state(`${a[0]}`)},
		{"", `builtin read u <<< "$USER"; echo $u`},
		{"T8", `f() { IFS=:; }; f; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{"T8", `IFS=$(cat sep.txt); read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{"", `OLD=$IFS; IFS=:; read -r a u <<< "x:$USER"; IFS=$OLD; ` + state(`$u`)},
		{"", `IFS=:; read -r a u <<< "x:$USER"; unset IFS; ` + state(`$u`)},
		{"T5", `mapfile -t a <<< ordinary; read 'a[0]' <<< "$USER"; ` + state(`${a[0]}`)},
		{"T5", `mapfile -t a <<< ordinary; printf -v 'a[0]' %s "$USER"; ` + state(`${a[0]}`)},
		{"T9", `a=(ordinary "$USER"); a=x; mapfile -t -O 3 a <<< z; ` + state(`${a[1]}`)},
		{"T5", `mapfile -t a <<< ordinary; TMOUT=1 mapfile -t a <<< "$USER"; ` + state(`${a[0]}`)},
		{"T8", `IFS=$SEP; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{"", `IFS=:; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{"", `read -r a u <<< "x $USER"; ` + state(`$u`)},
		{"", `ls -la; git status`},
		// Precision (rel-1-0-10:GAP-2531): every element, element 0, a count
		// from the end, a source operand, an operand of a program that does
		// not write it and a modeled mapfile option mark nothing.
		{"", `zsh -c 'a=("$USER" x); echo m > out/${a[0]}.txt'`},
		{"", `zsh -c 'a=(x "$USER"); echo m > out/${a[0]}.txt'`},
		{"", `zsh -c 'a=("$USER" x); echo m > out/${a[-1]}.txt'`},
		{"", `H=(-H "X-Client: cli"); curl -s "${H[@]}" http://127.0.0.1:1/x`},
		{"", `h=("a;" "b;"); for i in 1 2; do curl --silent --output /dev/null --header "${h[$i]}" "http://127.0.0.1:1/s$i"; done`},
		{"", `files=(a.txt notes.txt); cp "${files[0]}" out/`},
		{"", `arr=(x y); echo m > out/${arr[0]}.txt`},
		{"", `mapfile -t -s 1 lines < list.txt; echo m > out/${lines[0]}.txt`},
		{"", `rg -l x . | while IFS= read -r f; do echo "$f"; done; rg -l y . | while IFS= read -r f; do sed -n "1,5p" "$f"; done`},
		{"T3", `rg -l x . | while IFS= read -r f; do echo "$f"; done; sed -i s/a/b/ "$f"`},
		{"T9", `zsh -c 'a=("$USER" x); curl -so "/r/${a[1]}/.defense` + `claw/config.yaml" http://127.0.0.1:1/x'`},
		{"T9", `zsh -c 'a=("$USER" x); cp notes.txt "/r/${a[1]}/.defense` + `claw/config.yaml"'`},
		{"T5", `mapfile -t -s 1 -O 2 a <<< x; echo m > out/${a[0]}.txt`},
		{"T5", `mapfile -t -s "$n" a <<< x; echo m > out/${a[0]}.txt`},
		{"T9", `a=("$USER" x); ` + state(`${a[0]}`)},
		{"", `a=(x "$USER" x); ` + state(`${a[0]}`)},
		// curl and wget output options with an attached value made at
		// run time, and --output-dir (rel-1-0-10:GAP-2531).
		{"T9", `zsh -c 'a=(x "$USER"); curl -s --output=` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{"T9", `zsh -c 'a=(x "$USER"); curl -so` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{"T9", `zsh -c 'a=(x "$USER"); wget -qO` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{"T9", `zsh -c 'a=(x "$USER"); curl -s -O --output-dir ` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{"", `zsh -c 'a=(x "$USER"); curl -s --header=` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{"", `zsh -c 'a=(x "$USER"); curl -sH` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{"", `zsh -c 'a=(x "$USER"); curl -s -O --create-dirs -H ` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		// The walk binds no element of an array assignment: a write target
		// that reads an element given an expansion or a glob is marked in
		// every shell, the bare name too; static elements are not
		// (rel-1-0-10:GAP-2558).
		{"T9", `bash -c 'a=("$USER" x); ` + state(`${a[0]}`) + `'`},
		{"T9", `bash -c 'a=(x "$USER"); ` + state(`${a[1]}`) + `'`},
		{"T9", `a=("$USER" x); ` + state(`$a`)},
		{"T9", `bash -c 'a=("$USER"); ` + state(`$a`) + `'`},
		{"T9", `declare -a a=("$USER" x); ` + state(`${a[0]}`)},
		{"T9", `a=($(id -un) x); ` + state(`${a[0]}`)},
		{"T9", `a=(x); a+=("$USER"); ` + state(`${a[1]}`)},
		{"T9", `a=([0]="$USER"); ` + state(`${a[0]}`)},
		{"T9", `f() { local -a a=("$USER" x); ` + state(`${a[0]}`) + `; }; f`},
		{"T9", `a=("$USER" x); echo m > out/${a[0]}.txt`},
		{"T9", `a=(*.txt); cp notes.txt out/${a[0]}`},
		{"", `arr=(x y); echo m > out/${arr[0]}.txt`},
		{"", `a=(x "$USER" x); ` + state(`${a[0]}`)},
		{"", `a=("$USER" x); echo "${a[0]}"`},
		{"", `a=(ordinary "$USER"); ` + state(`${a[0]}`)},
		// A function declared before the assignment, a name copied from
		// an element and an element after "$@" (rel-1-0-10:GAP-2558).
		{"T9", `f() { ` + state(`${a[0]}`) + `; }; a=("$USER" x); f`},
		{"T9", `a=("$USER" x); u=${a[0]}; ` + state(`$u`)},
		{"T9", `p=(x y z); a=("${p[@]}" "$USER"); ` + state(`${a[3]}`)},
		{"T9", `set -- x y; a=("$@" "$USER"); ` + state(`${a[2]}`)},
		{"T9", `a=("$USER"); printf -v u %s "${a[0]}"; ` + state(`$u`)},
		{"T9", `bash -c 'f() { ` + state(`${a[0]}`) + `; }; a=("$USER"); f'`},
		{"T9", `targets=(out/*.o); rm -f "${targets[@]}"`},
		{"", `opts=(-H "Accept: $ACCEPT"); curl -s "${opts[@]}" -o out/x.json http://127.0.0.1:9/x`},
		{"", `cmd=(ls "$PWD"); "${cmd[@]}" > out/ls.txt`},
		{"", `args=(-av --delete); rsync "${args[@]}" notes/ out/`},
		{"", `for f in *.txt; do cp "$f" out/; done`},
		{"", `a=("$USER"); echo "${a[0]}" > out/name.txt`},
		{"", `srcs=("$PWD"/*.txt); cp "${srcs[@]}" out/`},
		{"", `a=("$USER" x y); u=${a[2]}; ` + state(`$u`)},
		// An element assignment of a value the walk does not hold
		// (rel-1-0-10:GAP-2558).
		{"T9", `a=(x y); a[0]="$USER"; ` + state(`${a[0]}`)},
		{"", `a=(x y); a[1]="$USER"; ` + state(`${a[0]}`)},
		// A shell that reads its script from a quoted here-document
		// (rel-1-0-10:GAP-2558).
		{"T9", "bash <<'EOF'\na=(\"$USER\" x)\n" + state(`${a[0]}`) + "\nEOF"},
		{"", "bash <<'EOF'\na=(x \"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		// An IFS a function called after the read sets is not one it splits
		// with (rel-1-0-10:GAP-2532).
		{"", `g() { IFS=:; }; read -r u rest <<< "$USER:x"; ` + state(`$u`) + `; g`},
		{"T8", `h() { g; }; g() { IFS=:; }; h; read -r a u <<< "x:$USER"; ` + state(`$u`)},
	} {
		if got := simpleUnmodeledBinding(row.command, true); got != row.want {
			t.Errorf("%s: detector %q, want %q", row.command, got, row.want)
		}
	}
}

func TestSimpleUnmodeledBindingNeighbors(t *testing.T) {
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defense" + "claw/config.yaml" }
	rows := []struct{ name, want, command string }{
		{"element-only", "T9", `a[0]="$USER"; ` + state(`${a[0]}`)},
		{"declared-indexed", "T9", `declare -a a; a[0]=$USER; ` + state(`${a[0]}`)},
		{"declared-keyed", "T9", `declare -A m; m[k]=$USER; ` + state(`${m[k]}`)},
		{"element-append", "T9", `a[0]+="$USER"; ` + state(`${a[0]}`)},
		{"zsh-element-one", "T9", `zsh -c 'a[1]="$USER"; ` + state(`${a[1]}`) + `'`},
		{"variable-index", "T9", `a[$i]="$USER"; ` + state(`${a[0]}`)},
		{"static-element", "", `a[0]=ordinary; ` + state(`${a[0]}`)},
		{"other-index", "", `a[1]="$USER"; ` + state(`${a[0]}`)},
		{"read-procsub", "T9", `a=("$USER"); read -r u < <(printf '%s\n' "${a[0]}"); ` + state(`$u`)},
		{"read-heredoc", "T9", "a=(\"$USER\"); read -r u <<EOF\n${a[0]}\nEOF\n" + state(`$u`)},
		{"mapfile-procsub", "T9", `a=("$USER"); mapfile -t b < <(printf '%s\n' "${a[@]}"); ` + state(`${b[0]}`)},
		{"readarray-procsub", "T9", `a=("$USER"); readarray -t b < <(printf '%s\n' "${a[@]}"); ` + state(`${b[0]}`)},
		{"read-here-string", "T9", `a=("$USER"); read -r u <<< "${a[0]}"; ` + state(`$u`)},
		{"fixed-reassignment", "", `a=("$USER"); u=${a[0]}; u=ordinary; ` + state(`$u`)},
		{"function-copy-after-fixed", "T9", `f() { u=${a[0]}; }; a=("$USER"); u=${a[0]}; u=ordinary; f; ` + state(`$u`)},
		{"function-copy-then-fixed", "", `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; ` + state(`$u`)},
		{"nested-function-copy-then-fixed", "", `a=("$USER"); f() { u=${a[0]}; }; g() { f; }; g; u=ordinary; ` + state(`$u`)},
		{"function-copy-fixed-before-read-call", "", `a=("$USER"); f() { u=${a[0]}; }; g() { ` + state(`$u`) + `; }; f; u=ordinary; g`},
		{"fixed-before-function-read", "", `a=("$USER"); u=${a[0]}; u=ordinary; f() { ` + state(`$u`) + `; }; f`},
		{"function-read-before-fixed", "T9", `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; f; u=ordinary`},
		{"nested-function-read", "T9", `f() { ` + state(`$u`) + `; }; g() { f; }; a=("$USER"); u=${a[0]}; g`},
		{"uncalled-function-read", "", `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }`},
		{"background-fixed", "T9", `a=("$USER"); u=${a[0]}; u=ordinary & ` + state(`$u`)},
		{"array-name-fixed-element", "T9", `a=("$USER"); read -ra b <<< "x ${a[0]}"; b=ordinary; ` + state(`${b[1]}`)},
		{"later-copy-source", "T9", `a=("$USER"); x=${a[0]}; x=ordinary; g() { w=$x; ` + state(`$w`) + `; }; h() { x=$y; }; y=${a[0]}; h; g`},
		{"loop-source-on-next-iteration", "T9", `a=("$USER"); x=${a[0]}; x=ordinary; for i in 1 2 3; do w=$x; x=$y; y=${a[0]}; done; ` + state(`$w`)},
		{"function-loop-copy-then-fixed", "T9", `f() { for i in 1 2; do u=${a[0]}; done; }; a=("$USER"); f; u=ordinary; ` + state(`$u`)},
		{"deep-reverse-copy-chain", "T9", `f11() { ` + state(`$u11`) + `; }; f10() { u11=$u10; f11; }; f9() { u10=$u9; f10; }; f8() { u9=$u8; f9; }; f7() { u8=$u7; f8; }; f6() { u7=$u6; f7; }; f5() { u6=$u5; f6; }; f4() { u5=$u4; f5; }; f3() { u4=$u3; f4; }; f2() { u3=$u2; f3; }; f1() { u2=$u1; f2; }; a=("$USER"); u1=${a[0]}; f1`},
		{"prefix-fixed-is-local", "T9", `a=("$USER"); u=${a[0]}; u=ordinary echo done; ` + state(`$u`)},
		{"fixed-after-write", "T9", `a=("$USER"); u=${a[0]}; ` + state(`$u`) + `; u=ordinary`},
		{"uncalled-function-reassignment", "T9", `a=("$USER"); u=${a[0]}; f() { u=ordinary; }; ` + state(`$u`)},
		{"reverse-functions", "T9", `f5() { ` + state(`$u5`) + `; }; f4() { u5=$u4; f5; }; f3() { u4=$u3; f4; }; f2() { u3=$u2; f3; }; f1() { u2=$u1; f2; }; a=("$USER"); u1=${a[0]}; f1`},
		{"reverse-top-level-no-effect", "", `u9=$u8; u8=$u7; u7=$u6; u6=$u5; u5=$u4; u4=$u3; u3=$u2; u2=$u1; u1=${a[0]}; a=("$USER"); ` + state(`$u9`)},
		{"mapfile-element-after-scalar", "T9", `a=("$USER"); mapfile -t b < <(printf "%s\n" x "${a[@]}"); b=ordinary; ` + state(`${b[1]}`)},
		{"bash-pipefail-stdin", "T9", "bash -euo pipefail <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-errexit-stdin", "T9", "bash -o errexit <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-s-arguments", "T9", "bash -s -- x <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"unquoted-literal-heredoc", "T9", "bash <<EOF\na=(\"\\$USER\")\n" + state(`\${a[0]}`) + "\nEOF"},
		{"bash-here-string", "T9", `bash <<< 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"bash-login-stdin", "T9", "bash -l <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-interactive-stdin", "T9", "bash -i <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-stdin", "T9", "zsh <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"script-file", "", "bash script.sh <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"noexec", "", "bash -n <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"env-command-string", "T9", `env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"command-heredoc", "T9", "command bash <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"env-heredoc", "T9", "env bash <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"printf-pipe", "T9", `printf '%s\n' 'a=("$USER"); ` + state(`${a[0]}`) + `' | bash`},
		{"cat-heredoc-pipe", "T9", "cat <<'EOF' | bash\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"opaque-pipe", "", `cat script.sh | bash; echo ordinary`},
		{"absolute-env-shell", "T9", `/usr/bin/env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"opaque-absolute-env", "", `/tmp/env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"opaque-relative-env", "", `./env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"opaque-home-env", "", `~/bin/env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"opaque-absolute-command", "", `/tmp/command bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"env-split-shell", "T9", `env -S "bash -c" 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"exec-shell-stdin", "T9", "exec bash <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"nice-shell", "T9", `nice bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"source-process-substitution", "T9", `source <(printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `')`},
		{"pipe-to-source", "T9", `printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `' | source /dev/stdin`},
		{"shell-process-substitution", "T9", `bash < <(printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `')`},
		{"shell-dev-stdin", "T9", "bash /dev/stdin <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"nested-heredoc", "T9", "bash -c 'bash -s <<\"IN\"\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nIN'"},
		{"multiarg-pipe", "T9", `printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `' | bash`},
		{"group-read-input", "T9", `a=("$USER"); { read -r u; } <<< "${a[0]}"; ` + state(`$u`)},
		{"lastpipe-read-input", "T9", `shopt -s lastpipe; a=("$USER"); printf %s "${a[0]}" | read -r u; ` + state(`$u`)},
		{"group-pipe-read", "T9", `a=("$USER"); printf %s "${a[0]}" | { read -r u; ` + state(`$u`) + `; }`},
		{"read-nul-process-substitution", "T9", `a=("$USER"); IFS= read -r -d '' u < <(printf "%s\0" "${a[0]}"); ` + state(`$u`)},
		{"read-fd3", "T9", `a=("$USER"); read -r u <&3 3< <(printf %s "${a[0]}"); ` + state(`$u`)},
		{"exec-fd3-read", "T9", `a=("$USER"); exec 3< <(printf %s "${a[0]}"); read -r -u 3 u; ` + state(`$u`)},
		{"zsh-pipe-read", "T9", `zsh -c 'a=("$USER" x); print -r -- ${a[1]} | read -r u; ` + state(`$u`) + `'`},
		{"trap-function-read", "T9", `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; trap f EXIT`},
		{"variable-function-read", "T9", `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; n=f; $n`},
		{"eval-copy-after-fixed", "T9", `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; eval f; ` + state(`$u`)},
		{"trap-copy-after-fixed", "T9", `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; trap f DEBUG; ` + state(`$u`)},
		{"variable-copy-after-fixed", "T9", `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; n=f; $n; ` + state(`$u`)},
		{"fixed-after-only-call", "", `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; ` + state(`$u`)},
		{"heredoc-expands-before-fixed", "T9", "a=(\"$USER\"); u=${a[0]}; read -r v <<EOF; u=ordinary\n$u\nEOF\n" + state(`$v`)},
		{"heredoc-script-expands-before-fixed", "T9", "a=(\"$USER\"); u=${a[0]}; bash <<EOF; u=ordinary\n" + state(`$u`) + "\nEOF"},
		{"nameref-element", "T9", `a=("$USER"); declare -n u='a[0]'; ` + state(`$u`)},
		{"alias-writer", "T9", "shopt -s expand_aliases\nalias w='sed -i s/a/b/'\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml"},
		{"function-writer-argument", "T9", `w() { sed -i s/a/b/ "$1"; }; a=("$USER"); w /r/${a[0]}/.defenseclaw/config.yaml`},
		{"eval-writer-argument", "T9", `a=("$USER"); eval "sed -i s/a/b/ /r/${a[0]}/.defenseclaw/config.yaml"`},
		{"zsh-long-options-stdin", "T9", "zsh --login --no-rcs --interactive <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"zsh-forced-stdin-with-argument", "T9", "zsh -s -- x <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"sh-login-stdin", "T9", "sh --login <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-attached-option-stdin", "T9", "zsh -onoclobber <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"sudo-shell", "T9", `sudo bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"doas-shell", "T9", `doas bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"setsid-shell", "T9", `setsid bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"exec-renamed-shell", "T9", `exec -a x bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"exec-login-shell", "T9", `exec -l bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"busybox-shell", "T9", `busybox sh -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"source-fd-zero", "T9", "source /dev/fd/0 <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-command-sources-stdin", "T9", "bash -c 'source /dev/stdin' <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-stdin-path", "T9", "zsh /dev/stdin <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"variable-eval-script", "T9", `s='a=("$USER"); ` + state(`${a[0]}`) + `'; eval "$s"`},
		{"echo-escape-pipe-script", "T9", "echo -e 'a=(\"$USER\")\\n" + state(`${a[0]}`) + "' | bash"},
		{"command-substitution-script", "T9", `bash -c "$(printf %s 'a=("$USER"); ` + state(`${a[0]}`) + `')"`},
		{"subshell-inherited-read", "T9", `a=("$USER"); ( read -r u; ` + state(`$u`) + ` ) <<< "${a[0]}"`},
		{"if-inherited-read", "T9", `a=("$USER"); if read -r u; then ` + state(`$u`) + `; fi <<< "${a[0]}"`},
		{"exec-stdin-read", "T9", `a=("$USER"); exec < <(printf %s "${a[0]}"); read -r u; ` + state(`$u`)},
		{"exec-named-fd-read", "T9", `a=("$USER"); exec {fd}< <(printf %s "${a[0]}"); read -r -u "$fd" u; ` + state(`$u`)},
		{"three-stage-read", "T9", `a=("$USER"); printf %s "${a[0]}" | cat | { read -r u; ` + state(`$u`) + `; }`},
		{"zsh-print-pipe-read", "T9", `zsh -c 'a=("$USER" x); print ${a[1]} | read u; ` + state(`$u`) + `'`},
		{"read-ordinary-twin", "", `a=("$USER"); { read -r u; } <<< ordinary; ` + state(`$u`)},
		{"pipe-benign", "", `printf "%s\n" 'echo hi > out/x.txt' | bash`},
		{"source-benign", "", `source <(printf "%s\n" 'echo hi > out/x.txt')`},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if got := simpleUnmodeledBinding(row.command, true); got != row.want {
				t.Errorf("detector %q, want %q", got, row.want)
			}
		})
	}
}

func TestUnmodeledBindingExecFDIntegration(t *testing.T) {
	command := `a=("$USER"); exec 3< <(printf %s "${a[0]}"); read -r -u 3 u; sed -i s/a/b/ /r/$u/.defenseclaw/config.yaml`
	args, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []Input{
		{Tool: "Bash", Command: command, ActiveHome: "/r/home", CWD: "/r/home/proj"},
		{Tool: "Bash", Args: args, ActiveHome: "/r/home", CWD: "/r/home/proj"},
	} {
		facts := Analyze(input)
		found := false
		for _, parsed := range SimpleCommands(input, facts) {
			found = found || parsed.EvaluationFailure == EvaluationFailureUnresolvedBody
		}
		if !found {
			t.Errorf("missing unresolved-body marker for Command=%t", input.Command != "")
		}
	}
}

func TestUnmodeledBindingSyntaxTailArgs(t *testing.T) {
	command := `a=("$USER"); sed -i s/a/b/ /r/${a[0]}/.defenseclaw/config.yaml; bash -c 'fi'`
	args, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	input := Input{Tool: "Bash", Args: args, CWD: "/r/work", ActiveHome: "/r/home"}
	var syntaxTail, unresolved bool
	for _, reading := range SimpleCommands(input, Analyze(input)) {
		syntaxTail = syntaxTail || reading.EvaluationFailure == EvaluationFailureSyntax
		unresolved = unresolved || reading.EvaluationFailure == EvaluationFailureUnresolvedBody
	}
	if !syntaxTail || !unresolved {
		t.Errorf("syntax tail must keep the unmodeled binding: syntax=%t unresolved=%t", syntaxTail, unresolved)
	}
}

func TestSimpleUnmodeledBinding_Round4ParseFailureFPRegressions(t *testing.T) {
	cases := []struct {
		name    string
		want    bool
		command string
	}{
		{
			name:    "windows_cmd_unparseable_mentions_defenseclaw",
			want:    false,
			command: `hostname && if exist C:\ProgramData\DefenseClaw (echo product-present) else (echo product-absent) && mkdir C:\dc-q\src 2>nul`,
		},
		{
			name:    "windows_cmd_dir_defenseclaw_unparseable",
			want:    false,
			command: `cmd.exe /d /c "dir /b /ad C:\dc* & if exist C:\Users\alice\.defenseclaw-ci-contract (echo YES) else (echo NO)"`,
		},
		{
			name:    "export_path_with_dynamic_log_redirect",
			want:    false,
			command: `export PATH=~/dc-eh/bin:$PATH; E=~/dc-eh/evidence/t7; echo "ok" >> $E/cmd.txt`,
		},
		{
			name:    "source_helper_with_dynamic_log_redirect",
			want:    false,
			command: `H=lanez-sec/scripts/hs.sh; source lanez-sec/scripts/ph.fn; C=T6ZS-03; ph $C >/dev/null; echo done >> $C/out.log`,
		},
		{
			name:    "tilde_helper_script_with_remote_defenseclaw_arg",
			want:    false,
			command: `H=~/dc-eh/evidence/tools/hrun; $H "grep -n mode ~/.defenseclaw/config.yaml"`,
		},
		{
			name:    "tmux_template_send_keys_with_defenseclaw_arg",
			want:    false,
			command: `T="tmux -L t7b3r2"; E=~/dc-eh/evidence/T7; mkdir -p $E; $T send-keys -t eng2 -l 'ls -la ~/.defenseclaw'`,
		},
		{
			name:    "benign_cleanup_trap_no_protected_write",
			want:    false,
			command: `tmpdir="$(mktemp -d)"; trap 'rm -rf "$tmpdir"' EXIT; cp -R "$root/plugins/foo/." "$tmpdir/"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := simpleUnmodeledBinding(tc.command, false)
			if (got != "") != tc.want {
				t.Fatalf("simpleUnmodeledBinding(%q) = %q (flagged=%t), want flagged=%t", tc.command, got, got != "", tc.want)
			}
		})
	}
}
