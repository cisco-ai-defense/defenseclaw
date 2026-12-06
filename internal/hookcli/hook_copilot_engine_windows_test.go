// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A Windows system file is locked for a standard (not elevated) token and
// writable for an elevated one; a file under the account's own profile (as
// %APPDATA%\npm installs are) is never locked, nor is a relative, UNC or
// missing path or a folder.
func TestCopilotEngineFilesLockedWindows(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	system := []string{filepath.Join(root, "System32", "cmd.exe"), filepath.Join(root, "System32", "notepad.exe")}
	elevated := windows.GetCurrentProcessToken().IsElevated()
	if got := copilotEngineFilesLocked(system...); got != !elevated {
		t.Fatalf("system files locked = %v, want %v (elevated %v)", got, !elevated, elevated)
	}
	own := filepath.Join(t.TempDir(), "copilot.exe")
	if err := os.WriteFile(own, []byte("engine"), 0o555); err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string][]string{
		"own file":                  {own},
		"own file next to a system": {system[0], own},
		"relative path":             {`Windows\System32\cmd.exe`},
		"UNC path":                  {`\\localhost\C$\Windows\System32\cmd.exe`},
		"missing file":              {filepath.Join(root, "System32", "defenseclaw-no-such-file.exe")},
		"a folder, not a file":      {filepath.Join(root, "System32")},
	} {
		if copilotEngineFilesLocked(files...) {
			t.Errorf("%s: locked, want not locked", name)
		}
	}
}
