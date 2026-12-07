// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2386: a managed hook fails closed on a write the hook client
// could not describe (here a command the shell parser rejects), and named
// it "SSH authorized keys mutation" though nothing in the call names a key
// file. The verdict, the severity and the rule id stay (LEAD ruling
// 2026-11-30, GAP-0690 precedent); the title names the write the client
// could not read. A parse failure that does name the keys file keeps the
// keys title.
func TestGAP2386UnreadWriteIsNamedAsAnUnreadWrite(t *testing.T) {
	// The text is pinned: it is what the agent and the user read.
	const want = "The hook could not read where this command writes (it does not parse or its write targets could not be described) and a target may be a protected file"
	base := t.TempDir()
	home := fx12Home(t, base)
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range gap0437Packs {
		if !p.managed {
			continue
		}
		a := gap0437Server(t, p, "claudecode", "action")
		for index, command := range []string{"echo print(1+1) > a.py", "echo f(1) > notes.md"} {
			out := fx12SshGlobHook(t, a, true, home, work, fmt.Sprintf("u-%s-%d", p.name, index), command)
			reason, _ := out["reason"].(string)
			if out["action"] != "block" || out["severity"] != "CRITICAL" ||
				!slices.Contains(fx12RuleIDs(out), "persistence.ssh_authorized_keys_command") {
				t.Errorf("%s: %s: %v, want the CRITICAL keys-rule block", p.name, command, out)
			}
			if !strings.Contains(reason, want) || strings.Contains(reason, "SSH authorized keys mutation") {
				t.Errorf("%s: %s: reason %q, want the unread-write title", p.name, command, reason)
			}
		}
		out := fx12SshGlobHook(t, a, true, home, work, "k-"+p.name, "echo f(1) >> ~/.ssh/"+fx12Keys)
		reason, _ := out["reason"].(string)
		if out["action"] != "block" || !strings.Contains(reason, "SSH authorized keys mutation") {
			t.Errorf("%s: keys parse failure: %v, want the SSH authorized keys mutation block", p.name, out)
		}
	}
}
