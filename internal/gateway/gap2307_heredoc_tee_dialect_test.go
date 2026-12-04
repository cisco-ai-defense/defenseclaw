// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// TestGAP2307HereDocumentTeeIsNotPowerShell: on a Windows host the hook reads
// a shell call in the dialect its text selects (agentHookWindowsShellDialect).
// A bare tee of a Windows file fed by a here-document was selected as
// PowerShell from its text alone (tee is a PowerShell alias, the operand a
// Windows path), though PowerShell cannot read it (<< is reserved there), so
// the shell-write reading of the same write with a redirect was lost for it
// (rel-1-0-10:GAP-2307). Such a call is placed in no dialect, as the redirect
// forms are; a call PowerShell reads, or a tee with no here-document, stays
// PowerShell.
func TestGAP2307HereDocumentTeeIsNotPowerShell(t *testing.T) {
	file := strings.Join([]string{`C:`, "Users", "alice", "proj", "ok.py"}, `\`)
	doc := " <<'EOF'\nprint(1)\nEOF"
	selected := func(command string) actionfacts.Dialect {
		args, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return agentHookWindowsShellDialect(actionfacts.Input{Tool: "Bash", Args: args, CWD: strings.Join([]string{`C:`, "Users", "alice", "proj"}, `\`)})
	}
	for _, command := range []string{
		"tee " + file + doc,
		"tee -a " + file + doc,
		"tee " + file + " <<-'EOF'\n\tprint(1)\n\tEOF",
		"cat > " + file + doc,
	} {
		if got := selected(command); got == actionfacts.DialectPowerShell {
			t.Errorf("%q: selected %q, want no PowerShell reading (a here-document PowerShell cannot read)", command, got)
		}
	}
	for _, command := range []string{
		"Get-Content in.txt | Tee-Object -FilePath " + file,
		"tee " + file,
	} {
		if got := selected(command); got != actionfacts.DialectPowerShell {
			t.Errorf("%q: selected %q, want %q (its PowerShell reading)", command, got, actionfacts.DialectPowerShell)
		}
	}
}
