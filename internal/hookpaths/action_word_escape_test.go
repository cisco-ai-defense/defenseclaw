// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestActionWordValueUsesShellEscapeRules(t *testing.T) {
	home := t.TempDir()
	assignedHome := filepath.Join(home, "assigned")
	for _, row := range []struct{ word, want string }{
		{`a\ b`, "a b"},
		{`"a\ b"`, `a\ b`},
		{`"a\"b"`, `a"b`},
		{`'a\ b'`, `a\ b`},
		{`$HOME/a\ b`, assignedHome + "/a b"},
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

// A Windows shell can read a drive path with native separators, while Git
// Bash removes POSIX escapes. An absolute POSIX result must still be judged
// even if the original word also begins with a native drive spelling.
func TestWindowsNativeDriveDoesNotDropPOSIXProtectedReading(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows path readings")
	}
	home := t.TempDir()
	key := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := home
	bare := "echo x > " + key
	escaped := "echo x > " + strings.ReplaceAll(strings.ReplaceAll(key, `\`, `\\`), "authorized_keys", `authorized_key\s`)
	for _, command := range []string{bare, escaped} {
		if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, actionfacts.DialectPOSIX, nil); got != "protected-target" {
			t.Errorf("protected decision %q for %q", got, command)
		}
		if !KnownProtectedWriteTarget(command, cwd, home, nil, func(path string) bool { return filepath.Clean(path) == key }) {
			t.Errorf("protected write target missed for %q", command)
		}
	}
	if got := NativeWindowsRedirectOperands("echo x >& " + key); len(got) != 1 || got[0] != key {
		t.Errorf("native duplicate-output redirect = %v, want key", got)
	}
}
