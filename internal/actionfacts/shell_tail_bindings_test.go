// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// rel-1-0-10:GAP-2458: mapfile and readarray as data, over the one option
// grammar of the builtin.
func TestMapfileCallGrammar(t *testing.T) {
	for _, row := range []struct {
		call, array, fd, input string
		unknown                bool
		elements               []string
	}{
		{call: `mapfile a`, array: "a", fd: "0", input: "x\ny\n", elements: []string{"x\n", "y\n"}},
		{call: `mapfile -t a`, array: "a", fd: "0", input: "x\ny\n", elements: []string{"x", "y"}},
		{call: `readarray -t a`, array: "a", fd: "0", input: "x\ny", elements: []string{"x", "y"}},
		{call: `builtin mapfile -t a`, array: "a", fd: "0", input: "x\n", elements: []string{"x"}},
		{call: `command readarray -t`, array: "MAPFILE", fd: "0", input: "x\n", elements: []string{"x"}},
		{call: `mapfile -tn1 a`, array: "a", fd: "0", input: "x\ny\n", elements: []string{"x"}},
		{call: `mapfile -t -n 0 a`, array: "a", fd: "0", input: "x\ny\n", elements: []string{"x", "y"}},
		{call: `mapfile -t -s 1 a`, array: "a", fd: "0", input: "x\ny\n", elements: []string{"y"}},
		{call: `mapfile -t -d : a`, array: "a", fd: "0", input: "x:y\n", elements: []string{"x", "y\n"}},
		{call: `mapfile -d '' a`, array: "a", fd: "0", input: "x\n", elements: []string{"x\n"}},
		{call: `mapfile -t -u 3 a`, array: "a", fd: "3", input: "x\n", elements: []string{"x"}},
		{call: `mapfile -t -O 2 a`, array: "a", fd: "0", input: "x\n", elements: []string{"x"}},
		{call: `mapfile -t -- a`, array: "a", fd: "0", input: "x\n", elements: []string{"x"}},
		{call: `mapfile -t -C cb a`, unknown: true},
		{call: `mapfile -t -c 1 a`, array: "a", fd: "0", input: "x\n", elements: []string{"x"}},
		{call: `mapfile -t a b`, unknown: true},
		{call: `mapfile -t 1x`, unknown: true},
		{call: `mapfile -t $v`, unknown: true},
		{call: `mapfile -x a`, unknown: true},
		{call: `mapfile -t -n x a`, unknown: true},
		{call: `mapfile -t -u $fd a`, unknown: true},
		{call: `a=x mapfile -t a`, unknown: true},
	} {
		call, ok := readTestStmt(t, row.call).Cmd.(*syntax.CallExpr)
		if !ok {
			t.Fatalf("%q is not a call", row.call)
		}
		mapfile, isMapfile := ParseMapfileCall(call)
		if !isMapfile {
			t.Errorf("%q: not read as mapfile", row.call)
			continue
		}
		if (mapfile.Unknown != "") != row.unknown {
			t.Errorf("%q: unknown %q, want %t", row.call, mapfile.Unknown, row.unknown)
			continue
		}
		if row.unknown {
			continue
		}
		if mapfile.Array != row.array || mapfile.FD != row.fd {
			t.Errorf("%q: array %q fd %q, want %q %q", row.call, mapfile.Array, mapfile.FD, row.array, row.fd)
		}
		if got, fits := mapfile.Elements(row.input); !fits || !slices.Equal(got, row.elements) {
			t.Errorf("%q of %q: elements %q (fits %t), want %q", row.call, row.input, got, fits, row.elements)
		}
	}
	for _, call := range []string{`read a`, `echo mapfile`, `$m -t a`} {
		parsed, ok := readTestStmt(t, call).Cmd.(*syntax.CallExpr)
		if !ok {
			t.Fatalf("%q is not a call", call)
		}
		if _, isMapfile := ParseMapfileCall(parsed); isMapfile {
			t.Errorf("%q: read as mapfile", call)
		}
	}
	// The bound is counted: more records than the walk keeps is no array.
	call := readTestStmt(t, `mapfile -t a`).Cmd.(*syntax.CallExpr)
	mapfile, _ := ParseMapfileCall(call)
	if _, fits := mapfile.Elements(strings.Repeat("x\n", mapfileMaxElements+1)); fits {
		t.Errorf("over %d records: fits", mapfileMaxElements)
	}
}

// rel-1-0-10:GAP-2460: zsh keeps the trailing separator in the last name and
// trims REPLY as a name (zsh 5.9), and splits only a command substitution of
// a stage argument; bash read -a gives every field to the array.
func TestReadShellFlavors(t *testing.T) {
	for _, row := range []struct {
		call, input, ifs string
		bash, zsh        []string
	}{
		{`read u`, "a:\n", ":", []string{"a"}, []string{"a:"}},
		{`read u v`, "x:y:\n", ":", []string{"x", "y"}, []string{"x", "y:"}},
		{`read u v`, "x::\n", ":", []string{"x", ""}, []string{"x", ":"}},
		{`read u`, " x : \n", " :", []string{"x"}, []string{"x :"}},
		{`read u v w`, "x : : y\n", " :", []string{"x", "", "y"}, []string{"x", "", "y"}},
		{`read u`, "/a/b/\n", "/", []string{"/a/b/"}, []string{"/a/b/"}},
		{`read`, "  x : y  \n", ReadUnsetIFS, []string{"  x : y  "}, []string{"x : y"}},
		{`read u`, "a b\n", ReadUnsetIFS, []string{"a b"}, []string{"a b"}},
	} {
		call := readTestStmt(t, row.call).Cmd.(*syntax.CallExpr)
		read, _ := ParseReadCall(call)
		for _, flavor := range []struct {
			flavor ShellFlavors
			want   []string
		}{{FlavorBash, row.bash}, {FlavorZsh, row.zsh}} {
			readings, _ := read.ReadingsIn(flavor.flavor, row.input, row.ifs, 1)
			if len(readings) != 1 || !slices.Equal(readings[0], flavor.want) {
				t.Errorf("%q of %q IFS %q flavor %d: %q, want %q", row.call, row.input, row.ifs, flavor.flavor, readings, flavor.want)
			}
		}
	}
	for _, row := range []struct {
		input, ifs string
		want       []string
	}{
		{"a b c\n", ReadUnsetIFS, []string{"a", "b", "c"}},
		{"a::b:\n", ":", []string{"a", "", "b"}},
		{":a\n", ":", []string{"", "a"}},
		{" a : b \n", " :", []string{"a", "b"}},
	} {
		read, _ := ParseReadCall(readTestStmt(t, `read -ra arr`).Cmd.(*syntax.CallExpr))
		if !read.ArrayOnly || !read.Array || read.Names[0] != "arr" {
			t.Fatalf("read -ra arr: ArrayOnly %t Array %t names %q", read.ArrayOnly, read.Array, read.Names)
		}
		if got, ok := read.ArrayFields(row.input, row.ifs); !ok || !slices.Equal(got, row.want) {
			t.Errorf("read -a of %q IFS %q: %q, want %q", row.input, row.ifs, got, row.want)
		}
	}
	for _, call := range []string{`read -a arr x`, `read -A arr`, `read -a $n`, `read -a arr -p`} {
		read, _ := ParseReadCall(readTestStmt(t, call).Cmd.(*syntax.CallExpr))
		if read.ArrayOnly {
			t.Errorf("%q: ArrayOnly", call)
		}
	}
	if FlavorsOf("") != FlavorBash|FlavorZsh || FlavorsOf("zsh") != FlavorZsh || FlavorsOf("/bin/zsh") != FlavorZsh ||
		FlavorsOf("bash") != FlavorBash || FlavorsOf("sh") != FlavorBash {
		t.Error("FlavorsOf")
	}
}

// shellTailTexts are the texts of the simple commands of command, run by the
// login home under /r.
func shellTailTexts(t *testing.T, command string) []string {
	t.Helper()
	input := Input{Tool: "Bash", Command: command, ActiveHome: "/r/home", CWD: "/r/home/proj"}
	var got []string
	for _, simple := range SimpleCommands(input, Analyze(input)) {
		if simple.EvaluationFailure == EvaluationFailureUnresolvedBody {
			// The unmodeled-binding marker (unmodeled_bindings.go).
			continue
		}
		if simple.EvaluationFailure != "" {
			t.Fatalf("evaluation failure %q for %s", simple.EvaluationFailure, command)
		}
		got = append(got, simple.Text)
	}
	return got
}

func TestSimpleFunctionArgumentWriterSkipsDeadCalls(t *testing.T) {
	const writer = `w() { sed -i s/a/b/ "/r/$1/.defenseclaw/config.yaml"; }; `
	for _, row := range []struct {
		name, call string
		want       int
	}{
		{"direct call", `w "$USER"`, 1},
		{"true branch", `if true; then w "$USER"; fi`, 1},
		{"conditional and", `[ -n "$X" ] && w "$USER"`, 1},
		{"conditional branch", `if cmd; then w "$USER"; fi`, 1},
		{"false branch", `if false; then w "$USER"; fi`, 0},
		{"false and", `false && w "$USER"`, 0},
		{"true or", `true || w "$USER"`, 0},
		{"false loop", `while false; do w "$USER"; done`, 0},
		{"renamed false", `false() { :; }; if false; then w "$USER"; fi`, 1},
		{"false function in uncalled function", `f() { false() { :; }; }; if false; then w "$USER"; fi`, 0},
		{"false function in dead branch", `if false; then false() { :; }; fi; if false; then w "$USER"; fi`, 0},
		{"false function in child shell", `(false() { :; }); if false; then w "$USER"; fi`, 0},
		{"false function declared in child then called outside", `(f() { false() { :; }; }); f; if false; then w "$USER"; fi`, 0},
		{"false function in same child shell", `(false() { :; }; if false; then w "$USER"; fi)`, 1},
		{"eval renames false", `eval 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"builtin eval renames false", `builtin eval 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"command eval may rename false", `command eval 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"source may rename false", `. ./setup.sh; if false; then w "$USER"; fi`, 1},
		{"source in uncalled function", `f() { . ./setup.sh; }; if false; then w "$USER"; fi`, 1},
		{"source in dead branch", `if false; then . ./setup.sh; fi; if false; then w "$USER"; fi`, 0},
		{"string later evaluated", `code='false() { :; }'; eval "$code"; if false; then w "$USER"; fi`, 1},
		{"here doc later evaluated", "read -r code <<'EOF'\nfalse() { :; }\nEOF\neval \"$code\"; if false; then w \"$USER\"; fi", 1},
		{"dynamic command may rename false", `x=eval; $x 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"alias may rename false", `shopt -s expand_aliases; alias false=true; if false; then w "$USER"; fi`, 1},
		{"alias false in uncalled function", `f() { alias false=true; }; if false; then w "$USER"; fi`, 1},
		{"alias false in dead branch", `if false; then alias false=true; fi; if false; then w "$USER"; fi`, 0},
		{"unrelated exit trap", `trap ':' EXIT; if false; then w "$USER"; fi`, 0},
		{"unrelated alias", `alias unrelated=printf; if false; then w "$USER"; fi`, 0},
		{"alias lookup only", `alias false; if false; then w "$USER"; fi`, 0},
		{"fixed dynamic colon", `x=:; $x; if false; then w "$USER"; fi`, 1},
		{"unrelated function", `other() { :; }; if false; then w "$USER"; fi`, 0},
		{"unrelated variable", `PATH=/bin; x=value; if false; then w "$USER"; fi`, 0},
		{"enable false", `enable -n false; if false; then w "$USER"; fi`, 1},
		{"enable false in uncalled function", `f() { enable -n false; }; if false; then w "$USER"; fi`, 0},
		{"enable false in dead branch", `if false; then enable -n false; fi; if false; then w "$USER"; fi`, 0},
		{"enable unrelated", `enable -n printf; if false; then w "$USER"; fi`, 0},
		{"eval after dead call", `if false; then w "$USER"; fi; eval 'false() { :; }'`, 0},
		{"eval in uncalled function", `f() { eval 'false() { :; }'; }; if false; then w "$USER"; fi`, 1},
		{"eval in dead branch", `if false; then eval 'false() { :; }'; fi; if false; then w "$USER"; fi`, 0},
		{"eval in called function", `f() { eval 'false() { :; }'; }; f; if false; then w "$USER"; fi`, 1},
		{"eval in function called later", `f() { eval 'false() { :; }'; }; if false; then w "$USER"; fi; f`, 1},
		{"eval in nested called function", `f() { eval 'false() { :; }'; }; g() { f; }; g; if false; then w "$USER"; fi`, 1},
		{"eval in command substitution", `x=$(eval 'false() { :; }'); if false; then w "$USER"; fi`, 0},
		{"eval in process substitution", `cat <(eval 'false() { :; }'); if false; then w "$USER"; fi`, 0},
		{"eval in same subshell", `(eval 'false() { :; }'; if false; then w "$USER"; fi)`, 1},
		{"eval before subshell writer", `eval 'false() { :; }'; (if false; then w "$USER"; fi)`, 1},
		{"eval in explicit subshell", `(eval 'false() { :; }'); if false; then w "$USER"; fi`, 0},
		{"eval function called in subshell", `f() { eval 'false() { :; }'; }; (f); if false; then w "$USER"; fi`, 1},
		{"eval function called before subshell writer", `f() { eval 'false() { :; }'; }; (f; if false; then w "$USER"; fi)`, 1},
		{"eval function declared in subshell", `(f() { eval 'false() { :; }'; }); f; if false; then w "$USER"; fi`, 0},
		{"eval function declared and called in subshell", `(f() { eval 'false() { :; }'; }; f; if false; then w "$USER"; fi)`, 1},
		{"eval in background", `eval 'false() { :; }' & if false; then w "$USER"; fi`, 0},
		{"eval function called in background", `f() { eval 'false() { :; }'; }; f & if false; then w "$USER"; fi`, 1},
		{"eval in pipeline first stage", `eval 'false() { :; }' | cat; if false; then w "$USER"; fi`, 0},
		{"eval in last pipeline stage", `shopt -s lastpipe; printf x | eval 'false() { :; }'; if false; then w "$USER"; fi`, 1},
		{"eval in brace group", `{ eval 'false() { :; }'; }; if false; then w "$USER"; fi`, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := len(simpleFunctionArgumentWriteReadings(writer+row.call, "/r", 4)); got != row.want {
				t.Errorf("projected writers = %d, want %d", got, row.want)
			}
		})
	}
	for _, row := range []struct {
		name string
		dead int
	}{
		{"one dead eval", 1}, {"two dead evals", 2},
		{"three dead evals", 3}, {"sixteen dead evals", 16},
	} {
		t.Run(row.name, func(t *testing.T) {
			dead := strings.Repeat(`if false; then eval 'false() { :; }'; fi; `, row.dead)
			command := writer + dead + `if false; then w "$USER"; fi`
			if got := len(simpleFunctionArgumentWriteReadings(command, "/r", 4)); got != 0 {
				t.Errorf("projected writers = %d, want 0", got)
			}
		})
	}
}

func TestSharedGuardRebindBeforeCalledFunction(t *testing.T) {
	const body = `f() { if false; then printf changed; fi; }; `
	for _, row := range []struct {
		name, script string
		want         bool
	}{
		{"live eval before call", `eval 'false() { :; }'; f`, true},
		{"eval after call", `f; eval 'false() { :; }'`, true},
		{"uncalled eval before call", `g() { eval 'false() { :; }'; }; f`, true},
		{"dead eval before call", `if false; then eval 'false() { :; }'; fi; f`, false},
		{"unrelated alias before call", `alias other=true; f`, false},
		{"child eval before call", `(eval 'false() { :; }'); f`, false},
		{"false function before call", `false() { :; }; f`, true},
		{"indirect false function before later call", `eval ':'; false() { :; }; f`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			file, ok := shellparse.Parse(body + row.script)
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
				t.Fatal("guard not found")
			}
			if got := order.guardReboundBefore(file, "false", guard); got != row.want {
				t.Errorf("rebound = %v, want %v", got, row.want)
			}
		})
	}
}

// rel-1-0-10:GAP-2458, GAP-2459, GAP-2460: the walk reads the login into
// the state path through an array element, after a pipe into read (zsh, or
// bash with lastpipe) and with zsh's splitting; the near benign forms do not
// name the login's state.
func TestSimpleCommandsShellTailBindings(t *testing.T) {
	state := "sed -i x '/r/home/.defense" + "claw/config.yaml'"
	write := func(word string) string { return "sed -i x /r/" + word + "/.defense" + "claw/config.yaml" }
	for _, row := range []struct {
		name, command string
		reads         bool
	}{
		{"mapfile here-string", `mapfile -t a <<< "$USER"; ` + write(`${a[0]}`), true},
		{"readarray here-string", `readarray -t a <<< "$USER"; ` + write(`${a[0]}`), true},
		{"mapfile process substitution", `mapfile -t a < <(echo $USER); ` + write(`${a[0]}`), true},
		{"mapfile pipe group", `echo $USER | { mapfile -t a; ` + write(`${a[0]}`) + `; }`, true},
		{"mapfile plain name", `mapfile -t a <<< "$USER"; ` + write(`$a`), true},
		{"mapfile default array", `mapfile -t <<< "$USER"; ` + write(`${MAPFILE[0]}`), true},
		{"mapfile second element", `printf '%s\n' x $USER | { mapfile -t a; ` + write(`${a[1]}`) + `; }`, true},
		{"mapfile last element", `printf '%s\n' x $USER | { mapfile -t a; ` + write(`${a[-1]}`) + `; }`, true},
		{"mapfile every element", `mapfile -t a <<< "$USER"; ` + write(`"${a[@]}"`), true},
		{"mapfile origin", `mapfile -t -O 1 a <<< "$USER"; ` + write(`${a[1]}`), true},
		{"mapfile delimiter", `mapfile -t -d : a <<< "$USER:x"; ` + write(`${a[0]}`), true},
		{"mapfile here-doc", "mapfile -t a <<EOF\n$USER\nEOF\n" + write(`${a[0]}`), true},
		{"mapfile nested bash", `bash -c 'mapfile -t a <<< "$USER"; ` + write(`${a[0]}`) + `'`, true},
		{"read -a", `read -ra a <<< "$USER x"; ` + write(`${a[0]}`), true},
		{"pipe read", `echo $USER | read u; ` + write(`$u`), true},
		{"pipe read two names", `echo $USER x | read u rest; ` + write(`$u`), true},
		{"pipe read in zsh", `zsh -c 'echo $USER | read u; ` + write(`$u`) + `'`, true},
		{"pipe read in bash with lastpipe", `bash -c 'shopt -s lastpipe; echo $USER | read u; ` + write(`$u`) + `'`, true},
		{"zsh unsplit argument", `X="x $USER"; printf '%s\n' $X | { read a u; ` + write(`$u`) + `; }`, true},
		{"zsh unsplit argument in zsh", `zsh -c 'X="x $USER"; printf "%s\n" $X | { read a u; ` + write(`$u`) + `; }'`, true},
		{"bash split argument", `X="x $USER"; printf '%s\n' $X | while read u; do ` + write(`$u`) + `; done`, true},
		// mapfile is a bash 4 builtin: sh, dash, ksh and bash 3.2 have none,
		// so the binding before it stays a reading; -O 1 keeps element 0.
		{"mapfile rebinding in sh", `sh -c 'u=$USER; mapfile -t u <<< ordinary; ` + write(`$u`) + `'`, true},
		// dash has no here-string (a syntax error, nothing runs): a file input.
		{"mapfile rebinding in dash", `dash -c 'u=$USER; mapfile -t u < list.txt; ` + write(`$u`) + `'`, true},
		{"mapfile rebinding in ksh", `ksh -c 'u=$USER; mapfile -t u <<< ordinary; ` + write(`$u`) + `'`, true},
		{"readarray rebinding in sh", `sh -c 'u=$USER; readarray -t u <<< ordinary; ` + write(`$u`) + `'`, true},
		{"mapfile rebinding in bash", `bash -c 'u=$USER; mapfile -t u <<< ordinary; ` + write(`$u`) + `'`, true},
		{"mapfile origin keeps the scalar", `bash -c 'u=$USER; mapfile -t -O 1 u <<< ordinary; ` + write(`$u`) + `'`, true},
		{"mapfile origin keeps element 0", `bash -c 'u=$USER; mapfile -t -O 1 u <<< ordinary; ` + write(`${u[0]}`) + `'`, true},
		{"mapfile rebinding at the top level", `u=$USER; mapfile -t u <<< ordinary; ` + write(`$u`), true},
		{"shell IFS read", `IFS=:; read -r a u <<< "x:$USER"; ` + write(`$u`), true},
		// The full reading counts the IFS statements that can run before the
		// read (review F2, F3).
		{"shell IFS saved and restored", `OLD=$IFS; IFS=:; read -r a u <<< "x:$USER"; IFS=$OLD; ` + write(`$u`), true},
		{"shell IFS unset after the read", `IFS=:; read -r a u <<< "x:$USER"; unset IFS; ` + write(`$u`), true},
		{"shell IFS in an uncalled function", `g() { IFS=$1; }; IFS=:; read -r a u <<< "x:$USER"; ` + write(`$u`), true},
		{"shell IFS set after the read", `read -r u rest <<< "$USER:x"; ` + write(`$u`) + `; IFS=:`, false},
		{"element 0 of a scalar", `u=$USER; ` + write(`${u[0]}`), true},
		{"array kept by a printf without -v", `mapfile -t a <<< "$USER"; printf '%s\n' "${a[@]}"; ` + write(`${a[0]}`), true},
		// printf -v NAME takes the value it formats (rel-1-0-10:GAP-2480).
		{"printf -v of the login", `u=ordinary; printf -v u %s "$USER"; ` + write(`$u`), true},
		{"printf -v -- of the login", `u=ordinary; printf -v u -- %s "$USER"; ` + write(`$u`), true},
		{"printf -vNAME of the login", `u=ordinary; printf -vu %s "$USER"; ` + write(`$u`), true},
		{"printf -v of the login in a quoted format", `u=ordinary; printf -v u "%s" "$USER"; ` + write(`$u`), true},
		{"printf -v of the login in bash", `bash -c 'u=ordinary; printf -v u %s "$USER"; ` + write(`$u`) + `'`, true},
		{"printf -v with the format used again", `u=ordinary; printf -v u %s%s "$USER" "" x; ` + write(`$u`), false},
		{"printf -vNAME away keeps the zsh reading", `u=$USER; printf -vu %s ordinary; ` + write(`$u`), true},
		{"printf -v away in sh keeps the reading before", `sh -c 'u=$USER; printf -v u %s ordinary; ` + write(`$u`) + `'`, true},
		{"printf -v of a value made at run time keeps the reading before", `u=$USER; printf -v u %s "$(cat notes.txt)"; ` + write(`$u`), true},
		{"printf -v with an escape keeps the reading before", `u=$USER; printf -v u "%s\n" ordinary; ` + write(`$u`), true},
		// An IFS set by a function called before the read reaches it, one a
		// loop sets again before its next pass too (rel-1-0-10:GAP-2532).
		{"shell IFS in a function called before the read", `g() { IFS=:; }; g; read -r a u <<< "x:$USER"; ` + write(`$u`), true},
		{"shell IFS in a function a called function calls", `h() { g; }; g() { IFS=:; }; h; read -r a u <<< "x:$USER"; ` + write(`$u`), true},
		{"shell IFS set again in a loop", `for i in 1 2; do read -r a u <<< "x:$USER"; ` + write(`$u`) + `; IFS=:; done`, true},
		// The shell of the call itself may have no printf -v (dash): the
		// value before it stays a reading at the top level, as for mapfile.
		{"printf -v away keeps the reading before at the top level", `u=$USER; printf -v u %s ordinary; ` + write(`$u`), true},
		// builtin and command skip a function named after the builtin they
		// run: a declared printf or read does not replace them
		// (rel-1-0-10:GAP-2472).
		{"command printf -v past a printf function", `printf() { :; }; ` + `u=ordinary; command printf -v u %s "$USER"; ` + write(`$u`), true},
		{"builtin printf -v past a printf function", `printf() { :; }; ` + `u=ordinary; builtin printf -v u %s "$USER"; ` + write(`$u`), true},
		{"builtin read past a read function", `read() { :; }; ` + `builtin read u <<< "$USER"; ` + write(`$u`), true},
		{"command read past a read function", `read() { :; }; ` + `command read u <<< "$USER"; ` + write(`$u`), true},
		// A declared function named break runs instead of the builtin: the
		// loop may run again (rel-1-0-10:GAP-2532).
		{"shell IFS set in a loop whose break is a function", `break() { :; }; ` + `while :; do read -r a u <<< "x:$USER"; ` + write(`$u`) + `; IFS=:; break; done`, true},
		// Benign twins.
		{"read function runs for a plain read", `read() { :; }; ` + `read u <<< "$USER"; ` + write(`$u`), false},
		{"command function runs for command read", `command() { :; }; ` + `command read u <<< "$USER"; ` + write(`$u`), false},
		{"builtin function runs for builtin printf", `builtin() { :; }; ` + `u=ordinary; builtin printf -v u %s "$USER"; ` + write(`$u`), false},
		{"printf -v -- away in bash", `bash -c 'u=$USER; printf -v u -- %s ordinary; ` + write(`$u`) + `'`, false},
		{"printf -v away in zsh", `zsh -c 'u=$USER; printf -v u %s ordinary; ` + write(`$u`) + `'`, false},
		{"printf -v away in bash", `bash -c 'u=$USER; printf -v u %s ordinary; ` + write(`$u`) + `'`, false},
		{"printf -v of another word", `u=ordinary; printf -v u %s other; ` + write(`$u`), false},
		{"shell IFS in a function called after the read", `g() { IFS=:; }; read -r u rest <<< "$USER:x"; ` + write(`$u`) + `; g`, false},
		{"shell IFS set in a loop that breaks after it", `while :; do read -r u rest <<< "$USER:x"; ` + write(`$u`) + `; IFS=:; break; done`, false},
		{"mapfile keeps the newline", `mapfile a <<< "$USER"; ` + write(`"${a[0]}"`), false},
		{"array element after a read of it", `printf '%s\n' x $USER | { mapfile -t a; read 'a[1]' <<< other; ` + write(`${a[1]}`) + `; }`, false},
		{"array element after a printf -v of it", `mapfile -t a <<< "$USER"; printf -v 'a[0]' %s other; ` + write(`${a[0]}`), false},
		{"array element after a declare of it", `mapfile -t a <<< "$USER"; declare a[0]=other; ` + write(`${a[0]}`), false},
		{"array element after an unset", `mapfile -t a <<< "$USER"; unset a; ` + write(`${a[0]}`), false},
		{"mapfile of another word", `mapfile -t a <<< "ordinary"; ` + write(`${a[0]}`), false},
		{"mapfile in zsh", `zsh -c 'mapfile -t a <<< "$USER"; ` + write(`${a[0]}`) + `'`, false},
		{"mapfile element past the end", `mapfile -t a <<< "$USER"; ` + write(`${a[1]}`), false},
		{"array element after a scalar change", `mapfile -t a <<< "$USER"; a=other; ` + write(`${a[0]}`), false},
		{"array element after an element write", `mapfile -t a <<< "$USER"; a[0]=other; ` + write(`${a[0]}`), false},
		{"array element after an array write", `mapfile -t a <<< "$USER"; a=(other); ` + write(`${a[0]}`), false},
		{"array element after another element write", `printf '%s\n' x $USER | { mapfile -t a; a[0]=y; ` + write(`${a[1]}`) + `; }`, true},
		{"array element after an array append", `printf '%s\n' x $USER | { mapfile -t a; a+=(y); ` + write(`${a[1]}`) + `; }`, true},
		{"appended element", `mapfile -t a <<< "x"; a+=($USER); ` + write(`${a[1]}`), true},
		{"mapfile rebinding of another word", `sh -c 'u=other; mapfile -t u <<< ordinary; ` + write(`$u`) + `'`, false},
		{"mapfile origin keeps another word", `bash -c 'u=other; mapfile -t -O 1 u <<< "$USER"; ` + write(`$u`) + `'`, false},
		{"pipe read in bash", `bash -c 'echo $USER | read u; ` + write(`$u`) + `'`, false},
		{"zsh unsplit in bash", `bash -c 'X="x $USER"; printf "%s\n" $X | { read a u; ` + write(`$u`) + `; }'`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := shellTailTexts(t, row.command)
			if has := slices.Contains(got, state); has != row.reads {
				t.Errorf("%s: reads the login state = %t, want %t (%q)", row.command, has, row.reads, got)
			}
		})
	}
}

// The array keys are no variables: an element the walk does not know, a
// changed NAME and an index it cannot read leave the word not static.
func TestSimpleArrayElements(t *testing.T) {
	vars := map[string]string{}
	simpleSetArray(vars, "a", []string{"x", "y*", "z"}, 0, false)
	word := func(text string) *syntax.Word {
		t.Helper()
		call := readTestStmt(t, "echo "+text).Cmd.(*syntax.CallExpr)
		return call.Args[1]
	}
	for _, row := range []struct {
		text, want string
		ok         bool
	}{
		{`${a[0]}`, "x", true}, {`$a`, "x", true}, {`${a[2]}`, "z", true}, {`${a[-1]}`, "z", true},
		{`${a[1]}`, "", false}, {`"${a[3]}"`, "", true}, {`${a[3]}`, "", false}, {`"${a[@]}"`, "", false}, {`${a[i]}`, "", false},
		{`${#a[@]}`, "", false}, {`${a[0]:-q}`, "x", true}, {`p${a[2]}q`, "pzq", true}, {`${a[01]}`, "", false},
	} {
		got, ok := simpleStaticWord(word(row.text), vars)
		if ok != row.ok || ok && got != row.want {
			t.Errorf("%s: %q %t, want %q %t", row.text, got, ok, row.want, row.ok)
		}
	}
	vars["a"] = "other"
	if _, ok := simpleStaticWord(word(`${a[2]}`), vars); ok {
		t.Error("an element after NAME changed is static")
	}
	delete(vars, "a")
	if _, ok := simpleStaticWord(word(`${a[2]}`), vars); ok {
		t.Error("an element after NAME was forgotten is static")
	}
	one := map[string]string{}
	simpleSetArray(one, "b", []string{"v"}, 0, false)
	if got, ok := simpleStaticWord(word(`"${b[@]}"`), one); !ok || got != "v" {
		t.Errorf(`"${b[@]}" of one element: %q %t`, got, ok)
	}
}
