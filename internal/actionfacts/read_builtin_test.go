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

// readTestStmt parses one statement for the read model tests.
func readTestStmt(t *testing.T, text string) *syntax.Stmt {
	t.Helper()
	file, ok := shellparse.Parse(text)
	if !ok || len(file.Stmts) != 1 {
		t.Fatalf("parse %q", text)
	}
	return file.Stmts[0]
}

// TestReadOptionEffectsCoverTheGrammar: every letter of the one grammar of
// read has an effect, and the model knows no letter the grammar does not.
func TestReadOptionEffectsCoverTheGrammar(t *testing.T) {
	letters := hereDocBuiltinOptionTable()["read"].letters
	for index := 0; index < len(letters); index++ {
		if _, ok := readOptionEffects()[letters[index]]; !ok {
			t.Errorf("letter -%c of the read grammar has no effect", letters[index])
		}
	}
	for letter := range readOptionEffects() {
		if !strings.ContainsRune(letters, rune(letter)) {
			t.Errorf("effect for -%c, a letter the read grammar does not have", letter)
		}
	}
}

// rel-1-0-10:GAP-2433: the read model gives every name of a read its value,
// for every option form, IFS prefix and record shape, as bash does.
func TestReadCallReadings(t *testing.T) {
	rows := []struct {
		call, input string
		names       []string
		want        [][]string
		certain     bool
		elsewhere   bool
		unknown     bool
		binds       bool
	}{
		{call: `read u`, input: "a b\n", names: []string{"u"}, want: [][]string{{"a b"}}, certain: true, binds: true},
		{call: `read -r u rest`, input: "a b c\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b c"}}, certain: true, binds: true},
		{call: `read a b c`, input: "  x   y  \n", names: []string{"a", "b", "c"}, want: [][]string{{"x", "y", ""}}, certain: true, binds: true},
		{call: `IFS=: read u rest`, input: "a:b:c\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b:c"}}, certain: true, binds: true},
		{call: `IFS=: read u rest`, input: "a:b:\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b"}}, certain: true, binds: true},
		{call: `IFS=: read -r a b c`, input: "1::3\n", names: []string{"a", "b", "c"}, want: [][]string{{"1", "", "3"}}, certain: true, binds: true},
		{call: `IFS= read -r u rest`, input: "  a b  \n", names: []string{"u", "rest"}, want: [][]string{{"  a b  ", ""}}, certain: true, binds: true},
		{call: `IFS=r read -r d`, input: "aliasdir\n", names: []string{"d"}, want: [][]string{{"aliasdi"}}, certain: true, binds: true},
		{call: `IFS=s read -r d`, input: "statealias\n", names: []string{"d"}, want: [][]string{{"statealias"}}, certain: true, binds: true},
		{call: `IFS=é read -r d`, input: "notesé\n", names: []string{"d"}, want: [][]string{{"notes"}}, certain: true, binds: true},
		{call: `read -r u`, input: "a\\b\n", names: []string{"u"}, want: [][]string{{"a\\b"}}, certain: true, binds: true},
		{call: `read u`, input: "a\\b\n", names: []string{"u"}, want: [][]string{{"ab"}}, certain: true, binds: true},
		{call: `read u rest`, input: "a\\ b c\n", names: []string{"u", "rest"}, want: [][]string{{"a b", "c"}}, certain: true, binds: true},
		{call: `read u`, input: "a\\\nb\n", names: []string{"u"}, want: [][]string{{"ab"}}, certain: true, binds: true},
		{call: `read u`, input: "a\nb\n", names: []string{"u"}, want: [][]string{{"a"}, {"b"}}, certain: true, binds: true},
		{call: `read u`, input: "a\nb", names: []string{"u"}, want: [][]string{{"a"}, {"b"}}, certain: true, binds: true},
		{call: `read -d : u`, input: "a:b:", names: []string{"u"}, want: [][]string{{"a"}, {"b"}}, binds: true},
		{call: `read -d: u`, input: "a:b:", names: []string{"u"}, want: [][]string{{"a"}, {"b"}}, binds: true},
		{call: `read -d '' u`, input: "a b\nc\n", names: []string{"u"}, want: [][]string{{"a b\nc"}}, binds: true},
		{call: `read -n 3 u`, input: "abcdef\n", names: []string{"u"}, want: [][]string{{"abc"}, {"def"}, {""}}, elsewhere: true, binds: true},
		{call: `read -rn3 u`, input: "abcdef\n", names: []string{"u"}, want: [][]string{{"abc"}, {"def"}, {""}}, elsewhere: true, binds: true},
		{call: `read -N 3 u`, input: "ab\ncd", names: []string{"u"}, want: [][]string{{"ab\n"}, {"cd"}}, binds: true},
		{call: `read -t 5 -r u rest`, input: "a b\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b"}}, elsewhere: true, binds: true},
		{call: `read -t5 u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, elsewhere: true, binds: true},
		{call: `read -t 0 u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, elsewhere: true, binds: true},
		{call: `IFS=', ' read a u`, input: "x,alice ,\n", names: []string{"a", "u"}, want: [][]string{{"x", "alice"}}, elsewhere: true, binds: true},
		{call: `IFS=: read a u`, input: "x:alice::\n", names: []string{"a", "u"}, want: [][]string{{"x", "alice::"}}, certain: true, binds: true},
		{call: `u=x read u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, elsewhere: true, binds: true},
		{call: `TMOUT=1 read u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, binds: true},
		{call: `read -n 0 u`, input: "a\n", names: []string{"u"}, elsewhere: true},
		{call: `read -p ">" -r u rest`, input: "a b\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b"}}, elsewhere: true, binds: true},
		{call: `read -rp ">" u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, elsewhere: true, binds: true},
		{call: `read -rs u rest`, input: "a b\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b"}}, certain: true, binds: true},
		{call: `read -r -- u rest`, input: "a b\n", names: []string{"u", "rest"}, want: [][]string{{"a", "b"}}, certain: true, binds: true},
		{call: `read -u 0 u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, binds: true},
		{call: `read -e u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, elsewhere: true, binds: true},
		{call: `builtin read u`, input: "a\n", names: []string{"u"}, want: [][]string{{"a"}}, certain: true, binds: true},
		{call: `read`, input: "  a b \n", names: []string{"REPLY"}, want: [][]string{{"  a b "}}, certain: true, binds: true},
		{call: `read -r`, input: "a\\b\n", names: []string{"REPLY"}, want: [][]string{{"a\\b"}}, certain: true, binds: true},
		// bash only: zsh has no -a, the read fails there (elsewhere).
		{call: `read -a arr`, input: "a b\n", names: []string{"arr"}, elsewhere: true, unknown: true, binds: true},
		{call: `read -A arr`, input: "a b\n", names: []string{"arr"}, unknown: true, binds: true},
		{call: `read $opt u`, input: "a\n", names: []string{"u"}, unknown: true, binds: true},
		{call: `read -k u`, input: "a\n", names: []string{"u"}, unknown: true, binds: true},
		{call: `read -q u`, input: "a\n", names: []string{"u"}, unknown: true, binds: true},
		{call: `read -x u`, input: "a\n", names: []string{"u"}, unknown: true},
		{call: `read -u $fd u`, input: "a\n", names: []string{"u"}, unknown: true, binds: true},
		{call: `read -d`, input: "a\n", names: []string{"REPLY"}, unknown: true},
		{call: `read 1x u`, input: "a\n", names: []string{"u"}, unknown: true, binds: true},
		{call: `IFS=$sep read u`, input: "a\n", names: []string{"u"}, unknown: true, binds: true},
	}
	for _, row := range rows {
		call, ok := readTestStmt(t, row.call).Cmd.(*syntax.CallExpr)
		if !ok {
			t.Fatalf("%q is not a call", row.call)
		}
		read, isRead := ParseReadCall(call)
		if !isRead {
			t.Errorf("%q: not read as a read", row.call)
			continue
		}
		if !slices.Equal(read.Names, row.names) {
			t.Errorf("%q: names %q, want %q", row.call, read.Names, row.names)
		}
		if read.Certain != row.certain || read.Elsewhere != row.elsewhere || (read.Unknown != "") != row.unknown || read.Binds() != row.binds {
			t.Errorf("%q: certain=%t elsewhere=%t unknown=%q binds=%t, want %t %t %t %t", row.call, read.Certain, read.Elsewhere,
				read.Unknown, read.Binds(), row.certain, row.elsewhere, row.unknown, row.binds)
		}
		if row.unknown {
			continue
		}
		ifs := ReadUnsetIFS
		if read.OwnIFS {
			ifs = read.IFS
		}
		got, _ := read.Readings(row.input, ifs, maxForkedStates)
		if !slices.EqualFunc(got, row.want, slices.Equal[[]string]) {
			t.Errorf("%q <<< %q: readings %q, want %q", row.call, row.input, got, row.want)
		}
	}
	for _, other := range []string{`echo read u`, `readarray u`, `$cmd u`, `mapfile -t u`} {
		if call, ok := readTestStmt(t, other).Cmd.(*syntax.CallExpr); ok {
			if _, isRead := ParseReadCall(call); isRead {
				t.Errorf("%q read as a call of read", other)
			}
		}
	}
}

// Opus checker FX12-READ round 2: only an unquoted expansion splits into
// arguments, at the shell's IFS. The expander is a plain one that returns
// a value with whitespace (as the hookpaths value tracker does); the walk's
// own refuses such an unquoted value, which leaves the input unknown.
func TestReadInputSplitsOnlyUnquotedExpansions(t *testing.T) {
	vars := map[string]string{"X": "x alice", "Y": "x:alice"}
	value := func(word *syntax.Word, _ bool) (string, bool) {
		var out strings.Builder
		var walk func(parts []syntax.WordPart) bool
		walk = func(parts []syntax.WordPart) bool {
			for _, part := range parts {
				switch part := part.(type) {
				case *syntax.Lit:
					out.WriteString(part.Value)
				case *syntax.SglQuoted:
					out.WriteString(part.Value)
				case *syntax.DblQuoted:
					if !walk(part.Parts) {
						return false
					}
				case *syntax.ParamExp:
					out.WriteString(vars[part.Param.Value])
				default:
					return false
				}
			}
			return true
		}
		known := walk(word.Parts)
		return out.String(), known
	}
	rows := []struct {
		text, ifs, want string
	}{
		{"printf '%s\\n' $X | while read u; do :; done", ReadUnsetIFS, "x\nalice\n"},
		{"printf '%s\\n' \"$X\" | while read u; do :; done", ReadUnsetIFS, "x alice\n"},
		{"echo $X | while read u; do :; done", ReadUnsetIFS, "x alice\n"},
		{"printf '%s\\n' $Y | while read u; do :; done", ":", "x\nalice\n"},
		{"printf '%s\\n' $Y | while read u; do :; done", ReadUnsetIFS, "x:alice\n"},
		{"printf '%s' $X | while read u; do :; done", ReadUnsetIFS, "xalice"},
	}
	for _, row := range rows {
		pipe := readTestStmt(t, row.text).Cmd.(*syntax.BinaryCmd)
		got, known := ReadInputOf(nil, pipe.Y.Redirs, pipe.X, "0").Text(value, row.ifs)
		if !known || got != row.want {
			t.Errorf("%q IFS %q: %q known=%t, want %q", row.text, row.ifs, got, known, row.want)
		}
	}
}

// rel-1-0-10:GAP-2433: the input of a read: a here-string, a here-document, a
// process substitution or the stage of a static echo or printf, the
// descriptor -u names; a file, a program or a dynamic word is unknown.
func TestReadInputOf(t *testing.T) {
	rows := []struct {
		text, fd string
		want     string
		known    bool
	}{
		{"while read u; do :; done <<< alpha", "0", "alpha\n", true},
		{"while read u; do :; done <<< \"alpha beta\"", "0", "alpha beta\n", true},
		{"while read u; do :; done <<EOF\nalpha beta\ngamma\nEOF", "0", "alpha beta\ngamma\n", true},
		{"while read u; do :; done <<'EOF'\nalpha\nEOF", "0", "alpha\n", true},
		{"while read u; do :; done < <(echo alpha beta)", "0", "alpha beta\n", true},
		{"while read u; do :; done < <(printf '%s\\n' alpha beta)", "0", "alpha\nbeta\n", true},
		{"while read u; do :; done < list.txt", "0", "", false},
		{"while read u; do :; done < <(cat list.txt)", "0", "", false},
		{"while read -u 3 u; do :; done 3<<< alpha", "3", "alpha\n", true},
		{"while read -u 3 u; do :; done <<< alpha", "3", "", false},
		{"while read u; do :; done 2>/dev/null <<< alpha", "0", "alpha\n", true},
		{"while read u; do :; done <<< $(cat list.txt)", "0", "", false},
	}
	for _, row := range rows {
		stmt := readTestStmt(t, row.text)
		input := ReadInputOf(nil, stmt.Redirs, nil, row.fd)
		got, known := input.Text(simpleReadInputValue(nil), ReadUnsetIFS)
		if known != row.known || known && got != row.want {
			t.Errorf("%q fd %s: %q known=%t, want %q known=%t", row.text, row.fd, got, known, row.want, row.known)
		}
	}
	stages := []struct {
		text, want string
		known      bool
	}{
		{"echo alpha beta | while read u; do :; done", "alpha beta\n", true},
		{"echo \"alpha\" beta | while read u; do :; done", "alpha beta\n", true},
		{"printf '%s\\n' alpha beta | while read u; do :; done", "alpha\nbeta\n", true},
		{"printf '%s' alpha | while read u; do :; done", "alpha", true},
		{"echo -e alpha | while read u; do :; done", "", false},
		{"echo 'a\\tb' | while read u; do :; done", "", false},
		{"echo a* | while read u; do :; done", "", false},
		{"ls | while read u; do :; done", "", false},
		{"printf '%d\\n' 1 | while read u; do :; done", "", false},
		{"printf '%s\\n' $(echo a b) | while read u; do :; done", "", false},
	}
	for _, row := range stages {
		pipe := readTestStmt(t, row.text).Cmd.(*syntax.BinaryCmd)
		input := ReadInputOf(nil, pipe.Y.Redirs, pipe.X, "0")
		got, known := input.Text(simpleReadInputValue(nil), ReadUnsetIFS)
		if known != row.known || known && got != row.want {
			t.Errorf("%q: %q known=%t, want %q known=%t", row.text, got, known, row.want, row.known)
		}
	}
}
