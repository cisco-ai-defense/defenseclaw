// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"slices"
	"strings"
	"testing"
)

// TestGAP2334LiteralWriterReadsLanguageLiterals: the inline-code writer reader
// reads a path or mode the language spells q(...), qq{...}, %q(...), r"..."
// or with a backtick as the plain literal, through the one effects grammar
// (rel-1-0-10 GAP-2334, GAP-2335). At afe9468760 each listed no operand.
func TestGAP2334LiteralWriterReadsLanguageLiterals(t *testing.T) {
	sh := strings.NewReplacer("^", string(rune(39)), "@BT@", string(rune(96))).Replace
	for _, c := range []struct{ command, want string }{
		{"perl -e \"open(F,q(>),q(/w/a.txt)); close F\"", "/w/a.txt"},
		{"perl -e ^open(F, q{>>}, qq[/w/b.txt])^", "/w/b.txt"},
		{"ruby -e ^File.write(%q(/w/c.txt), %q(x))^", "/w/c.txt"},
		{"node -e ^require(\"fs\").writeFileSync(@BT@/w/d.txt@BT@, \"x\")^", "/w/d.txt"},
		{"python3 -c \"import shutil; shutil.copy(^x^, r^/w/e.txt^)\"", "/w/e.txt"},
		{"python3 -c \"open(rb^/w/f.txt^, ^wb^).write(b^x^)\"", "/w/f.txt"},
	} {
		got := LiteralWriteOperands(sh(c.command), "/w", "/home/u")
		if !slices.Contains(got, c.want) {
			t.Errorf("%s: operands %q, want %s", sh(c.command), got, c.want)
		}
	}
	// A read, a print and an interpolating f-string name no fixed write.
	for _, command := range []string{
		"perl -e ^open(F, q(<), q(/w/a.txt))^", "perl -e ^print q(/w/a.txt)^",
		"python3 -c \"open(f^/w/{n}.txt^, ^w^)\"", "python3 -c \"print(open(r^/w/e.txt^).read())\"",
	} {
		if got := LiteralWriteOperands(sh(command), "/w", "/home/u"); len(got) > 0 {
			t.Errorf("%s: operands %q, want none", sh(command), got)
		}
	}
}
