// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// TestGAP1019EveryUnreadBuiltinIsUnknown is the root-cause row of
// rel-1-0-10:GAP-1019: every builtin of the one table (shellBuiltinNames)
// that readCall has no case for makes a later data consumer the unknown
// tier, unless hereDocInertBuiltins says it binds nothing; then it stays
// data. Every inert name is a builtin of the table and none has a case.
func TestGAP1019EveryUnreadBuiltinIsUnknown(t *testing.T) {
	// The readCall cases and prefixes, and the reserved words the parser
	// reads as clauses.
	read := map[string]bool{}
	for _, name := range []string{
		"printf", "read", "mapfile", "readarray", "wait", "getopts", "unset", "let",
		"export", "declare", "typeset", "local", "readonly", "alias", "hash", "enable",
		".", "source", "print", "set", "eval", "trap",
		"builtin", "command", "noglob", "nocorrect",
		"[[", "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "foreach",
		"function", "if", "in", "repeat", "select", "then", "time", "until", "while",
	} {
		read[name] = true
	}
	doc := shellparse.SyntaxTailHereDoc{Consumer: "cat > notes.txt", ScriptKnown: true}
	for _, name := range shellBuiltinNames {
		if read[name] {
			continue
		}
		got := syntaxTailHereDocConsumerIn(doc, []string{name + " x"})
		switch {
		case hereDocInertBuiltins[name] && got != hereDocData:
			t.Errorf("inert builtin %s: %d, want hereDocData", name, got)
		case !hereDocInertBuiltins[name] && got == hereDocData:
			t.Errorf("builtin %s: hereDocData, want the unknown tier", name)
		}
	}
	for name := range hereDocInertBuiltins {
		if !ShellBuiltin(name) || read[name] {
			t.Errorf("inert %s: not a builtin of the table, or one readCall reads", name)
		}
	}
}
