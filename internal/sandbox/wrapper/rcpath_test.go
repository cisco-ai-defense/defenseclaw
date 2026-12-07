// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package wrapper

import (
	"path/filepath"
	"testing"
)

// TestShellAndRCPathOnEveryPlatform runs on Windows too, where the shell
// script tests in wrapper_test.go are off.
func TestShellAndRCPathOnEveryPlatform(t *testing.T) {
	home := t.TempDir()
	alt := t.TempDir()
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	for _, row := range []struct {
		in   string
		vars map[string]string
		want string
	}{
		{"bash", nil, filepath.Join(home, ".bashrc")},
		{filepath.Join("usr", "bin", "zsh"), nil, filepath.Join(home, ".zshrc")},
		{"zsh", map[string]string{"ZDOTDIR": alt}, filepath.Join(alt, ".zshrc")},
		{"zsh", map[string]string{"ZDOTDIR": "relative"}, filepath.Join(home, ".zshrc")},
		{"fish", nil, filepath.Join(home, ".config", "fish", "config.fish")},
		{"fish", map[string]string{"XDG_CONFIG_HOME": alt}, filepath.Join(alt, "fish", "config.fish")},
	} {
		shell, err := ParseShell(row.in)
		if err != nil {
			t.Fatalf("ParseShell(%q): %v", row.in, err)
		}
		got, err := RCPath(shell, home, env(row.vars))
		if err != nil || got != row.want {
			t.Fatalf("RCPath(%s, %v) = %q, %v; want %q", shell, row.vars, got, err, row.want)
		}
	}
	if _, err := ParseShell("pwsh"); err == nil {
		t.Fatal("an unsupported shell was accepted")
	}
	if _, err := RCPath(Bash, "relative-home", nil); err == nil {
		t.Fatal("a relative home was accepted")
	}
}
