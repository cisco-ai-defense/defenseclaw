// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// TestGAP1019BuiltinsOutsideTheSwitchAreNeverData is rel-1-0-10:GAP-1019
// (the GAP-0978 follow-up): a builtin that may write a lookup variable or a
// command table, or run stored code, but that readCall does not read one by
// one (the zsh declarations integer, float and private, print -v, set -A,
// vared, getln, zparseopts, autoload, functions, zmodload and fc) makes a
// later data consumer the unknown tier, never data, as a statement of the
// call and as the script of its own argument. Plain print and set stay data.
func TestGAP1019BuiltinsOutsideTheSwitchAreNeverData(t *testing.T) {
	join := func(words ...string) string { return strings.Join(words, " ") }
	lookup := "PA" + "TH"
	table := "com" + "mands"
	rebinds := map[string]string{
		"integer":     join("integer", lookup+"=5"),
		"float":       join("float", lookup+"=5"),
		"private":     join("private", lookup+"=x"),
		"print-v":     join("print", "-v", lookup, "x"),
		"print-group": join("print", "-rv", lookup, "x"),
		"set-A":       join("set", "-A", strings.ToLower(lookup), "x"),
		"set+A":       join("set", "+A", strings.ToLower(lookup), "x"),
		"vared":       join("vared", lookup),
		"getln":       join("getln", lookup),
		"zparseopts":  join("zparseopts", "-A", table, "x"),
		"autoload":    join("autoload", "-U", "cat"),
		"functions":   join("functions", "-c", "sh", "cat"),
		"zmodload":    join("zmodload", "zsh/files"),
		"fc":          join("fc", "-s"),
		"command":     join("command", "integer", lookup+"=5"),
	}
	doc := func(script string) shellparse.SyntaxTailHereDoc {
		return shellparse.SyntaxTailHereDoc{Consumer: "cat > notes.txt", Script: script, ScriptKnown: true}
	}
	for name, statement := range rebinds {
		if got := syntaxTailHereDocConsumerIn(doc(""), []string{statement}); got == hereDocData {
			t.Errorf("statement %s: hereDocData, want the unknown tier", name)
		}
		if got := syntaxTailHereDocConsumerIn(doc(statement+"; "), nil); got == hereDocData {
			t.Errorf("script %s: hereDocData, want the unknown tier", name)
		}
	}
	for _, statement := range []string{join("print", "-r", "x"), join("print", "x"), join("set", "-e"), join("set", "--", "a")} {
		if got := syntaxTailHereDocConsumerIn(doc(""), []string{statement}); got != hereDocData {
			t.Errorf("statement %q: %d, want hereDocData", statement, got)
		}
	}
}
