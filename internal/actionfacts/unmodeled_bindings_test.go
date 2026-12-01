// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

// The unmodeled-binding detectors T1 to T8 (unmodeled_bindings.go): each
// marks a form the walk does not model when its binding reaches a write
// target, and only then.
func TestSimpleUnmodeledBinding(t *testing.T) {
	state := func(word string) string { return "sed -i s/a/b/ /r/" + word + "/.defense" + "claw/config.yaml" }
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
		{"T4", `zsh -c 'a=("$USER" x); ` + state(`${a[1]}`) + `'`},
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
		{"T5", `a=(ordinary "$USER"); a=x; mapfile -t -O 3 a <<< z; ` + state(`${a[1]}`)},
		{"T5", `mapfile -t a <<< ordinary; TMOUT=1 mapfile -t a <<< "$USER"; ` + state(`${a[0]}`)},
		{"T8", `IFS=$SEP; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{"", `IFS=:; read -r a u <<< "x:$USER"; ` + state(`$u`)},
		{"", `read -r a u <<< "x $USER"; ` + state(`$u`)},
		{"", `ls -la; git status`},
	} {
		if got := SimpleUnmodeledBinding(row.command); got != row.want {
			t.Errorf("%s: detector %q, want %q", row.command, got, row.want)
		}
	}
}
