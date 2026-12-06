// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// GAP-0577: the Codex page's managed section names, for each OS, the
// requirements file that carries the hooks and the hook program it runs.
// On Windows that program is the launch image StandaloneOptions names
// (HookLaunchBinaryPath, GAP-0751): <bin>\hooks\<16 hex>\defenseclaw-hook.exe,
// which the page writes with the folder as <digest>. LayoutOptions alone
// gives the transition image bin\defenseclaw-hook.exe, which a requirements
// file names only before Setup staged a hook folder or after hook-image retire.
func TestCodexPageNamesTheManagedHookFiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs-site", "content", "docs", "connectors", "codex.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	_, managedSection, ok := strings.Cut(string(raw), "## On a managed computer")
	if !ok {
		t.Fatal("codex.mdx has no managed section")
	}
	managedSection, _, _ = strings.Cut(managedSection, "\n## ")
	for _, tc := range []struct{ goos, row string }{{"linux", "Linux"}, {"darwin", "macOS"}, {"windows", "Windows"}} {
		var layout managed.StandaloneLayout
		if tc.goos == "windows" {
			layout, err = managed.StandaloneWindowsLayoutForRoots(`C:\Program Files`, `C:\ProgramData`)
		} else {
			layout, err = managed.StandaloneLayoutFor(tc.goos)
		}
		if err != nil {
			t.Fatal(err)
		}
		opts := LayoutOptions(layout, `C:\Program Files`, `C:\ProgramData`)
		requirements, err := CodexRequirementsPath(opts)
		if err != nil {
			t.Fatal(err)
		}
		hook := opts.HookBinary
		if tc.goos == "windows" {
			hook = winpath.EnterpriseHookImagesRoot(strings.TrimRight(layout.BinDir, `\`)) + `\<digest>\` + winpath.EnterpriseHookImageName
		}
		want := "| " + tc.row + " | `" + requirements + "` | `" + hook + "` |"
		if !strings.Contains(managedSection, want) {
			t.Errorf("the managed section has no row %s", want)
		}
	}
}
