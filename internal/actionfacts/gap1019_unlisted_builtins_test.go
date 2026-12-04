// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// TestGAP1019UnlistedZshBuiltinsAreNeverData is the rel-1-0-10:GAP-1019 fold
// (CHK-VBNOW14-1): a zsh builtin that readCall has no case for and that is not
// known to bind nothing makes a later data consumer the unknown tier, never
// data, as a statement of the call and as the script of its own argument:
// zstyle and zformat write a named parameter, zregexparse writes its
// parameters, emulate with -c runs code, and disable turns a builtin off so
// its name runs another program. The precommand modifiers noglob and
// nocorrect are read as prefixes: the command after them is judged.
func TestGAP1019UnlistedZshBuiltinsAreNeverData(t *testing.T) {
	join := func(words ...string) string { return strings.Join(words, " ") }
	lookup := "PA" + "TH"
	assign := join("integer", lookup+"=5")
	rebinds := map[string]string{
		"zstyle-s":          join("zstyle", "-s", ":x", "y", lookup),
		"zstyle-a":          join("zstyle", "-a", ":x", "y", strings.ToLower(lookup)),
		"zstyle-b":          join("zstyle", "-b", ":x", "y", lookup),
		"zformat-f":         join("zformat", "-f", lookup, "x"),
		"zformat-a":         join("zformat", "-a", strings.ToLower(lookup), ":", "x"),
		"zregexparse":       join("zregexparse", "p", "q", "x"),
		"emulate-c":         join("emulate", "zsh", "-c", "'"+assign+"'"),
		"emulate-group":     join("emulate", "-L", "zsh", "-c", "'"+assign+"'"),
		"disable":           join("disable", "echo"),
		"noglob-integer":    join("noglob", assign),
		"nocorrect-integer": join("nocorrect", assign),
		"noglob-export":     join("noglob", "export", lookup+"=x"),
		"nocorrect-export":  join("nocorrect", "export", lookup+"=x"),
		"noglob-command":    join("noglob", "command", assign),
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
	// A modifier before a command that binds nothing, and builtins that bind
	// nothing, stay data.
	for _, statement := range []string{
		join("noglob", "echo", "x"), join("nocorrect", "cd", "src"), join("noglob"),
		join("cd", "src"), join("echo", "x"), join("true"), join("shopt", "-s", "nullglob"),
		join("setopt", "extendedglob"), join("pwd"), join("test", "-f", "x"), join("exec", "3>&1"),
	} {
		if got := syntaxTailHereDocConsumerIn(doc(""), []string{statement}); got != hereDocData {
			t.Errorf("statement %q: %d, want hereDocData", statement, got)
		}
	}
}
