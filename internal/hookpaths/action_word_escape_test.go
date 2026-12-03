// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func TestActionWordValueUsesShellEscapeRules(t *testing.T) {
	home := t.TempDir()
	assignedHome := filepath.Join(home, "assigned")
	for _, row := range []struct{ word, want string }{
		{`a\ b`, "a b"},
		{`"a\ b"`, `a\ b`},
		{`"a\"b"`, `a"b`},
		{`'a\ b'`, `a\ b`},
		{`$HOME/a\ b`, filepath.Join(assignedHome, "a b")},
		{`~/a\ b`, filepath.Join(assignedHome, "a b")},
	} {
		file, err := syntax.NewParser().Parse(strings.NewReader("mv /tmp/input "+row.word), "")
		if err != nil {
			t.Fatal(err)
		}
		call := file.Stmts[0].Cmd.(*syntax.CallExpr)
		got, fixed := actionWordValue(call.Args[2], actionValues{"HOME": assignedHome}, home, home)
		if !fixed || got != row.want {
			t.Errorf("%q: %q fixed=%v, want %q", row.word, got, fixed, row.want)
		}
	}
}
