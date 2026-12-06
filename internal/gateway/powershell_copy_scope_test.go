// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// The destination exemption belongs to Copy-Item alone. A following
// Add-Content through an existing junction still writes authorized_keys.
func TestPowerShellCopyDestinationDoesNotExemptLaterWrite(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows junction and PowerShell path reading")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	keysDir := filepath.Join(home, ".ssh")
	other := filepath.Join(cwd, "other")
	for _, dir := range []string{cwd, keysDir, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(keysDir, "authorized_keys"), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.Junction(t, keysDir, filepath.Join(other, "keysdir"))
	for _, command := range []string{
		`Set-Location other; Copy-Item -Path missing -Destination keysdir\authorized_keys -ErrorAction SilentlyContinue; Add-Content -Path keysdir\authorized_keys -Value marker`,
	} {
		input := actionfacts.Input{Tool: "powershell", Command: command, CWD: cwd,
			ActiveHome: home, DialectHint: actionfacts.DialectPowerShell}
		request := trustedActionRequest{Input: input}
		if !trustedExistingAuthorizedKeysSymlinkWrite(request, actionfacts.Analyze(input)) {
			t.Errorf("later write through existing junction was not protected")
		}
	}
	// A later copy with an unbound parameter cannot borrow the first
	// copy's static destination exemption.
	testenv.Junction(t, keysDir, filepath.Join(cwd, "keysdir"))
	command := `Copy-Item -Path missing -Destination keysdir\authorized_keys -ErrorAction SilentlyContinue; Copy-Item -Path other -Destination keysdir\authorized_keys -Force:$unknown`
	input := actionfacts.Input{Tool: "powershell", Command: command, CWD: cwd,
		ActiveHome: home, DialectHint: actionfacts.DialectPowerShell}
	if !trustedExistingAuthorizedKeysSymlinkWrite(trustedActionRequest{Input: input}, actionfacts.Analyze(input)) {
		t.Fatal("unbound second copy borrowed the first copy's destination")
	}
	benign := actionfacts.Input{Tool: "powershell",
		Command: `Copy-Item -Path missing -Destination other\a.txt; Copy-Item -Path missing -Destination other\b.txt`,
		CWD:     cwd, ActiveHome: home, DialectHint: actionfacts.DialectPowerShell}
	if trustedExistingAuthorizedKeysSymlinkWrite(trustedActionRequest{Input: benign}, actionfacts.Analyze(benign)) {
		t.Fatal("two statically bound benign copies were blocked")
	}
}
