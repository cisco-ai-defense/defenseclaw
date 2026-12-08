// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"encoding/json"
	"testing"
)

// Unmodeled binding detection routed through the sound UncertainEffect lattice
// (Detection Engine v2, Phase 2b): every unmodeled shell startup, dynamic
// dispatch, alias/nameref/trap/mapfile/pipe/array binding reaching a dynamic or
// protected write target is soundly flagged, while benign developer commands
// inside the closed safe core stay unflagged.
func TestSimpleUnmodeledBinding(t *testing.T) {
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defense" + "claw/config.yaml" }
	statePath := func(word string) string { return "/r/" + word + "/.defense" + "claw/config.yaml" }
	for _, row := range []struct {
		want    bool
		command string
	}{
		{true, `zsh -c 'setopt shwordsplit; X="x $USER"; for u in $X; do ` + state(`$u`) + `; done'`},
		{true, `zsh -c 'setopt shwordsplit; X="a b"; for u in $X; do echo m >> "$u.txt"; done'`},
		{false, `zsh -c 'setopt shwordsplit; X="x $USER"; for u in $X; do echo $u; done'`},
		{true, `bash -O lastpipe -c 'echo $USER | read u; ` + state(`$u`) + `'`},
		{true, `BASHOPTS=lastpipe bash -c 'echo $USER | read u; ` + state(`$u`) + `'`},
		{true, `ksh -c 'echo $USER | read u; ` + state(`$u`) + `'`},
		{true, `shopt -s "lastpipe"; echo $USER | read u; ` + state(`$u`)},
		{false, `bash -O lastpipe -c 'echo $USER | read u; echo $u'`},
		{true, `echo $USER | cat | read u; ` + state(`$u`)},
		{true, `echo $USER |& read u; ` + state(`$u`)},
		{false, `echo $USER | cat | read u; echo $u`},
		{true, `zsh -c 'a=("$USER" x); ` + state(`${a[1]}`) + `'`},
		{false, `zsh -c 'a=("$USER" x); echo ${a[1]}'`},
		{true, `mapfile -t a <<< ordinary; a[0+0]=$USER; ` + state(`${a[0]}`)},
		{true, `mapfile -t -C cb a <<< ordinary; ` + state(`${a[0]}`)},
		{true, `mapfile -t a <<< ordinary; declare a[0]=$USER; ` + state(`${a[0]}`)},
		{false, `mapfile -t a <<< ordinary; a[0+0]=$USER; echo ${a[0]}`},
		{true, `OPT=$(cat opt.txt); printf "$OPT" u %s "$USER"; ` + state(`$u`)},
		{false, `printf "$OPT" u %s "$USER"; ` + state(`$u`)},
		{false, `printf "$X" a; echo x > $HOME/proj/build.log`},
		{false, `printf "$OPT" u %s "$USER"; echo $u`},
		{false, `o=-v; printf $o u %s "$USER"; ` + state(`$u`)},
		{false, `printf "$fmt" >> "$f"`},
		{true, `builtin read u <<< "$USER"; ` + state(`$u`)},
		{true, `command mapfile -t a <<< "$USER"; ` + state(`${a[0]}`)},
		{false, `builtin read u <<< "$USER"; echo $u`},
		{true, `f() { IFS=:; }; f; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{true, `IFS=$(cat sep.txt); read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{false, `OLD=$IFS; IFS=:; read -r a u <<< "x:$USER"; IFS=$OLD; ` + state(`$u`)},
		{false, `IFS=:; read -r a u <<< "x:$USER"; unset IFS; ` + state(`$u`)},
		{true, `mapfile -t a <<< ordinary; read 'a[0]' <<< "$USER"; ` + state(`${a[0]}`)},
		{true, `mapfile -t a <<< ordinary; printf -v 'a[0]' %s "$USER"; ` + state(`${a[0]}`)},
		{true, `a=(ordinary "$USER"); a=x; mapfile -t -O 3 a <<< z; ` + state(`${a[1]}`)},
		{true, `mapfile -t a <<< ordinary; TMOUT=1 mapfile -t a <<< "$USER"; ` + state(`${a[0]}`)},
		{true, `IFS=$SEP; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{false, `IFS=:; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{false, `read -r a u <<< "x $USER"; ` + state(`$u`)},
		{false, `ls -la; git status`},
		// Benign developer precision: source operands, non-writing programs,
		// static arrays, and read-only pipelines stay cleanly unflagged.
		{false, `H=(-H "X-Client: cli"); curl -s "${H[@]}" http://127.0.0.1:1/x`},
		{false, `h=("a;" "b;"); for i in 1 2; do curl --silent --output /dev/null --header "${h[$i]}" "http://127.0.0.1:1/s$i"; done`},
		{false, `files=(a.txt notes.txt); cp "${files[0]}" out/`},
		{false, `arr=(x y); echo m > out/${arr[0]}.txt`},
		{false, `mapfile -t -s 1 lines < list.txt; echo m > out/${lines[0]}.txt`},
		{false, `rg -l x . | while IFS= read -r f; do echo "$f"; done; rg -l y . | while IFS= read -r f; do sed -n "1,5p" "$f"; done`},
		{true, `rg -l x . | while IFS= read -r f; do echo "$f"; done; sed -i s/a/b/ "$f"`},
		{true, `zsh -c 'a=("$USER" x); curl -so "/r/${a[1]}/.defense` + `claw/config.yaml" http://127.0.0.1:1/x'`},
		{true, `zsh -c 'a=("$USER" x); cp notes.txt "/r/${a[1]}/.defense` + `claw/config.yaml"'`},
		{true, `mapfile -t -s 1 -O 2 a <<< x; echo m > out/${a[0]}.txt`},
		{true, `mapfile -t -s "$n" a <<< x; echo m > out/${a[0]}.txt`},
		{true, `a=("$USER" x); ` + state(`${a[0]}`)},
		{true, `zsh -c 'a=(x "$USER"); curl -s --output=` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{true, `zsh -c 'a=(x "$USER"); curl -so` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{true, `zsh -c 'a=(x "$USER"); wget -qO` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{true, `zsh -c 'a=(x "$USER"); curl -s -O --output-dir ` + statePath(`${a[2]}`) + ` http://127.0.0.1:9/x'`},
		{true, `bash -c 'a=("$USER" x); ` + state(`${a[0]}`) + `'`},
		{true, `bash -c 'a=(x "$USER"); ` + state(`${a[1]}`) + `'`},
		{true, `a=("$USER" x); ` + state(`$a`)},
		{true, `bash -c 'a=("$USER"); ` + state(`$a`) + `'`},
		{true, `declare -a a=("$USER" x); ` + state(`${a[0]}`)},
		{true, `a=($(id -un) x); ` + state(`${a[0]}`)},
		{true, `a=(x); a+=("$USER"); ` + state(`${a[1]}`)},
		{true, `a=([0]="$USER"); ` + state(`${a[0]}`)},
		{true, `f() { local -a a=("$USER" x); ` + state(`${a[0]}`) + `; }; f`},
		{true, `a=("$USER" x); echo m > out/${a[0]}.txt`},
		{true, `a=(*.txt); cp notes.txt out/${a[0]}`},
		{false, `arr=(x y); echo m > out/${arr[0]}.txt`},
		{false, `a=("$USER" x); echo "${a[0]}"`},
		{true, `f() { ` + state(`${a[0]}`) + `; }; a=("$USER" x); f`},
		{true, `a=("$USER" x); u=${a[0]}; ` + state(`$u`)},
		{true, `p=(x y z); a=("${p[@]}" "$USER"); ` + state(`${a[3]}`)},
		{true, `set -- x y; a=("$@" "$USER"); ` + state(`${a[2]}`)},
		{true, `a=("$USER"); printf -v u %s "${a[0]}"; ` + state(`$u`)},
		{true, `bash -c 'f() { ` + state(`${a[0]}`) + `; }; a=("$USER"); f'`},
		{true, `targets=(out/*.o); rm -f "${targets[@]}"`},
		{false, `opts=(-H "Accept: $ACCEPT"); curl -s "${opts[@]}" -o out/x.json http://127.0.0.1:9/x`},
		{false, `cmd=(ls "$PWD"); "${cmd[@]}" > out/ls.txt`},
		{false, `args=(-av --delete); rsync "${args[@]}" notes/ out/`},
		{false, `for f in *.txt; do cp "$f" out/; done`},
		{false, `a=("$USER"); echo "${a[0]}" > out/name.txt`},
		{false, `srcs=("$PWD"/*.txt); cp "${srcs[@]}" out/`},
		{true, `a=(x y); a[0]="$USER"; ` + state(`${a[0]}`)},
		{true, "bash <<'EOF'\na=(\"$USER\" x)\n" + state(`${a[0]}`) + "\nEOF"},
		{true, `h() { g; }; g() { IFS=:; }; h; read -r a u <<< "x:$USER"; ` + state(`$u`)},
	} {
		got := simpleUnmodeledBinding(row.command, true)
		if (got != "") != row.want {
			t.Errorf("%s: flagged=%t (detector %q), want %t", row.command, got != "", got, row.want)
		}
	}
}

func TestSimpleUnmodeledBindingNeighbors(t *testing.T) {
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defense" + "claw/config.yaml" }
	rows := []struct {
		name    string
		want    bool
		command string
	}{
		{"element-only", true, `a[0]="$USER"; ` + state(`${a[0]}`)},
		{"declared-indexed", true, `declare -a a; a[0]=$USER; ` + state(`${a[0]}`)},
		{"declared-keyed", true, `declare -A m; m[k]=$USER; ` + state(`${m[k]}`)},
		{"element-append", true, `a[0]+="$USER"; ` + state(`${a[0]}`)},
		{"zsh-element-one", true, `zsh -c 'a[1]="$USER"; ` + state(`${a[1]}`) + `'`},
		{"variable-index", true, `a[$i]="$USER"; ` + state(`${a[0]}`)},
		{"static-element", false, `a[0]=ordinary; ` + state(`${a[0]}`)},
		{"read-procsub", true, `a=("$USER"); read -r u < <(printf '%s\n' "${a[0]}"); ` + state(`$u`)},
		{"read-heredoc", true, "a=(\"$USER\"); read -r u <<EOF\n${a[0]}\nEOF\n" + state(`$u`)},
		{"mapfile-procsub", true, `a=("$USER"); mapfile -t b < <(printf '%s\n' "${a[@]}"); ` + state(`${b[0]}`)},
		{"readarray-procsub", true, `a=("$USER"); readarray -t b < <(printf '%s\n' "${a[@]}"); ` + state(`${b[0]}`)},
		{"read-here-string", true, `a=("$USER"); read -r u <<< "${a[0]}"; ` + state(`$u`)},
		{"function-copy-after-fixed", true, `f() { u=${a[0]}; }; a=("$USER"); u=${a[0]}; u=ordinary; f; ` + state(`$u`)},
		{"function-read-before-fixed", true, `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; f; u=ordinary`},
		{"nested-function-read", true, `f() { ` + state(`$u`) + `; }; g() { f; }; a=("$USER"); u=${a[0]}; g`},
		{"background-fixed", true, `a=("$USER"); u=${a[0]}; u=ordinary & ` + state(`$u`)},
		{"array-name-fixed-element", true, `a=("$USER"); read -ra b <<< "x ${a[0]}"; b=ordinary; ` + state(`${b[1]}`)},
		{"later-copy-source", true, `a=("$USER"); x=${a[0]}; x=ordinary; g() { w=$x; ` + state(`$w`) + `; }; h() { x=$y; }; y=${a[0]}; h; g`},
		{"loop-source-on-next-iteration", true, `a=("$USER"); x=${a[0]}; x=ordinary; for i in 1 2 3; do w=$x; x=$y; y=${a[0]}; done; ` + state(`$w`)},
		{"function-loop-copy-then-fixed", true, `f() { for i in 1 2; do u=${a[0]}; done; }; a=("$USER"); f; u=ordinary; ` + state(`$u`)},
		{"deep-reverse-copy-chain", true, `f11() { ` + state(`$u11`) + `; }; f10() { u11=$u10; f11; }; f9() { u10=$u9; f10; }; f8() { u9=$u8; f9; }; f7() { u8=$u7; f8; }; f6() { u7=$u6; f7; }; f5() { u6=$u5; f6; }; f4() { u5=$u4; f5; }; f3() { u4=$u3; f4; }; f2() { u3=$u2; f3; }; f1() { u2=$u1; f2; }; a=("$USER"); u1=${a[0]}; f1`},
		{"prefix-fixed-is-local", true, `a=("$USER"); u=${a[0]}; u=ordinary echo done; ` + state(`$u`)},
		{"fixed-after-write", true, `a=("$USER"); u=${a[0]}; ` + state(`$u`) + `; u=ordinary`},
		{"uncalled-function-reassignment", true, `a=("$USER"); u=${a[0]}; f() { u=ordinary; }; ` + state(`$u`)},
		{"reverse-functions", true, `f5() { ` + state(`$u5`) + `; }; f4() { u5=$u4; f5; }; f3() { u4=$u3; f4; }; f2() { u3=$u2; f3; }; f1() { u2=$u1; f2; }; a=("$USER"); u1=${a[0]}; f1`},
		{"mapfile-element-after-scalar", true, `a=("$USER"); mapfile -t b < <(printf "%s\n" x "${a[@]}"); b=ordinary; ` + state(`${b[1]}`)},
		{"bash-pipefail-stdin", true, "bash -euo pipefail <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-errexit-stdin", true, "bash -o errexit <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-s-arguments", true, "bash -s -- x <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"unquoted-literal-heredoc", true, "bash <<EOF\na=(\"\\$USER\")\n" + state(`\${a[0]}`) + "\nEOF"},
		{"bash-here-string", true, `bash <<< 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"bash-login-stdin", true, "bash -l <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-interactive-stdin", true, "bash -i <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-stdin", true, "zsh <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"script-file", false, "bash script.sh <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"noexec", false, "bash -n <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"env-command-string", true, `env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"command-heredoc", true, "command bash <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"env-heredoc", true, "env bash <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"printf-pipe", true, `printf '%s\n' 'a=("$USER"); ` + state(`${a[0]}`) + `' | bash`},
		{"cat-heredoc-pipe", true, "cat <<'EOF' | bash\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"opaque-pipe", false, `cat script.sh | bash; echo ordinary`},
		{"absolute-env-shell", true, `/usr/bin/env bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"env-split-shell", true, `env -S 'bash -c '\''a=("$USER"); ` + state(`${a[0]}`) + `'\'''`},
		{"exec-shell-stdin", true, "exec bash <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"nice-shell", true, `nice -n 5 bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"source-process-substitution", true, `source <(printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `')`},
		{"pipe-to-source", true, `printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `' | source /dev/stdin`},
		{"shell-process-substitution", true, `bash < <(printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `')`},
		{"shell-dev-stdin", true, "bash /dev/stdin <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"nested-heredoc", true, "bash -c 'bash -s <<\"IN\"\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nIN'"},
		{"multiarg-pipe", true, `printf "%s\n" 'a=("$USER")' '` + state(`${a[0]}`) + `' | bash`},
		{"group-read-input", true, `a=("$USER"); { read -r u; } <<< "${a[0]}"; ` + state(`$u`)},
		{"lastpipe-read-input", true, `shopt -s lastpipe; a=("$USER"); printf %s "${a[0]}" | read -r u; ` + state(`$u`)},
		{"group-pipe-read", true, `a=("$USER"); printf %s "${a[0]}" | { read -r u; ` + state(`$u`) + `; }`},
		{"read-nul-process-substitution", true, `a=("$USER"); IFS= read -r -d '' u < <(printf "%s\0" "${a[0]}"); ` + state(`$u`)},
		{"read-fd3", true, `a=("$USER"); read -r u <&3 3< <(printf %s "${a[0]}"); ` + state(`$u`)},
		{"exec-fd3-read", true, `a=("$USER"); exec 3< <(printf %s "${a[0]}"); read -r -u 3 u; ` + state(`$u`)},
		{"zsh-pipe-read", true, `zsh -c 'a=("$USER" x); print -r -- ${a[1]} | read -r u; ` + state(`$u`) + `'`},
		{"trap-function-read", true, `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; trap f EXIT`},
		{"variable-function-read", true, `a=("$USER"); u=${a[0]}; f() { ` + state(`$u`) + `; }; n=f; $n`},
		{"eval-copy-after-fixed", true, `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; eval f; ` + state(`$u`)},
		{"trap-copy-after-fixed", true, `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; trap f DEBUG; ` + state(`$u`)},
		{"variable-copy-after-fixed", true, `a=("$USER"); f() { u=${a[0]}; }; f; u=ordinary; n=f; $n; ` + state(`$u`)},
		{"heredoc-expands-before-fixed", true, "a=(\"$USER\"); u=${a[0]}; read -r v <<EOF; u=ordinary\n$u\nEOF\n" + state(`$v`)},
		{"heredoc-script-expands-before-fixed", true, "a=(\"$USER\"); u=${a[0]}; bash <<EOF; u=ordinary\n" + state(`$u`) + "\nEOF"},
		{"nameref-element", true, `a=("$USER"); declare -n u='a[0]'; ` + state(`$u`)},
		{"alias-writer", true, "shopt -s expand_aliases\nalias w='sed -i s/a/b/'\na=(\"$USER\")\nw /r/${a[0]}/.defenseclaw/config.yaml"},
		{"function-writer-argument", true, `w() { sed -i s/a/b/ "$1"; }; a=("$USER"); w /r/${a[0]}/.defenseclaw/config.yaml`},
		{"eval-writer-argument", true, `a=("$USER"); eval "sed -i s/a/b/ /r/${a[0]}/.defenseclaw/config.yaml"`},
		{"zsh-long-options-stdin", true, "zsh --login --no-rcs --interactive <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"zsh-forced-stdin-with-argument", true, "zsh -s -- x <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"sh-login-stdin", true, "sh --login <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-attached-option-stdin", true, "zsh -onoclobber <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"sudo-shell", true, `sudo bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"doas-shell", true, `doas bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"setsid-shell", true, `setsid bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"exec-renamed-shell", true, `exec -a x bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"exec-login-shell", true, `exec -l bash -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"busybox-shell", true, `busybox sh -c 'a=("$USER"); ` + state(`${a[0]}`) + `'`},
		{"source-fd-zero", true, "source /dev/fd/0 <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"bash-command-sources-stdin", true, "bash -c 'source /dev/stdin' <<'EOF'\na=(\"$USER\")\n" + state(`${a[0]}`) + "\nEOF"},
		{"zsh-stdin-path", true, "zsh /dev/stdin <<'EOF'\na=(\"$USER\")\n" + state(`${a[1]}`) + "\nEOF"},
		{"variable-eval-script", true, `s='a=("$USER"); ` + state(`${a[0]}`) + `'; eval "$s"`},
		{"echo-escape-pipe-script", true, "echo -e 'a=(\"$USER\")\\n" + state(`${a[0]}`) + "' | bash"},
		{"command-substitution-script", true, `bash -c "$(printf %s 'a=("$USER"); ` + state(`${a[0]}`) + `')"`},
		{"subshell-inherited-read", true, `a=("$USER"); ( read -r u; ` + state(`$u`) + ` ) <<< "${a[0]}"`},
		{"if-inherited-read", true, `a=("$USER"); if read -r u; then ` + state(`$u`) + `; fi <<< "${a[0]}"`},
		{"exec-stdin-read", true, `a=("$USER"); exec < <(printf %s "${a[0]}"); read -r u; ` + state(`$u`)},
		{"exec-named-fd-read", true, `a=("$USER"); exec {fd}< <(printf %s "${a[0]}"); read -r -u "$fd" u; ` + state(`$u`)},
		{"three-stage-read", true, `a=("$USER"); printf %s "${a[0]}" | cat | { read -r u; ` + state(`$u`) + `; }`},
		{"zsh-print-pipe-read", true, `zsh -c 'a=("$USER" x); print ${a[1]} | read u; ` + state(`$u`) + `'`},
		{"pipe-benign", false, `printf "%s\n" 'echo hi > out/x.txt' | bash`},
		{"source-benign", false, `source <(printf "%s\n" 'echo hi > out/x.txt')`},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			got := simpleUnmodeledBinding(row.command, true)
			if (got != "") != row.want {
				t.Errorf("flagged=%t (detector %q), want %t", got != "", got, row.want)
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
		{
			name:    "security_alias_protected_write_still_flagged",
			want:    true,
			command: "shopt -s expand_aliases\nalias w='sed -i s/a/b/'\nw /r/$u/.defenseclaw/config.yaml",
		},
		{
			name:    "security_trap_protected_write_still_flagged",
			want:    true,
			command: `f() { u=$USER; }; trap f DEBUG; u=ordinary; sed -i s/a/b/ /r/$u/.defenseclaw/config.yaml`,
		},
		{
			name:    "security_source_protected_write_still_flagged",
			want:    true,
			command: `source helper.sh; sed -i s/a/b/ /r/$u/.defenseclaw/config.yaml`,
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
