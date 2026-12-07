// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestNodeAuthorizedKeysTextUsesWriterDestination(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	protected := filepath.Join(home, ".ssh", "authorized_keys")
	for _, row := range []struct {
		name, code string
		block      bool
	}{
		{"data", `require("fs").writeFileSync("report.txt", "~/.ssh/authorized_keys")`, false},
		{"log", fmt.Sprintf(`require("fs").appendFileSync("log.txt", %q)`, protected), false},
		{"mention", `require("fs").writeFileSync("report.txt", "ok"); console.log("~/.ssh/authorized_keys")`, false},
		{"protected", fmt.Sprintf(`require("fs").writeFileSync(%q, "marker")`, protected), true},
		{"ordinary_then_protected", fmt.Sprintf(`require("fs").writeFileSync("report.txt", "~/.ssh/authorized_keys"); require("fs").appendFileSync(%q, "marker")`, protected), true},
		{"dynamic", `require("fs").writeFileSync(process.argv[1], "~/.ssh/authorized_keys")`, true},
		{"child_process", `require("fs").writeFileSync("report.txt", "ok"); require("child_process").exec("echo marker > ~/.ssh/authorized_keys")`, true},
		{"eval", `require("fs").writeFileSync("report.txt", "ok"); eval("require('fs').writeFileSync('~/.ssh/authorized_keys','marker')")`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := actionfacts.Input{Tool: "Bash", Command: "node -e '" + row.code + "'", CWD: cwd, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX}
			if got := trustedExistingAuthorizedKeysSymlinkWrite(trustedActionRequest{Input: input}, actionfacts.Analyze(input)); got != row.block {
				t.Errorf("protected write decision = %t, want %t", got, row.block)
			}
		})
	}
}

func TestDisplayAuthorizedKeysTextUsesRedirectDestination(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	for _, row := range []struct {
		name, command string
		block         bool
	}{
		{"quoted_text", `echo "check ~/.ssh/authorized_keys" > notes.txt`, false},
		{"path_as_text", `echo ~/.ssh/authorized_keys > report.txt`, false},
		{"protected_redirect", `echo marker > ~/.ssh/authorized_keys`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			input := actionfacts.Input{Tool: "Bash", Command: row.command, CWD: cwd, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX}
			if got := trustedExistingAuthorizedKeysSymlinkWrite(trustedActionRequest{Input: input}, actionfacts.Analyze(input)); got != row.block {
				t.Errorf("protected write decision = %t, want %t", got, row.block)
			}
		})
	}
}
