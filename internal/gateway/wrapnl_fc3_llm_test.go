// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "testing"

func TestWrapNLGeneratedExecPermissiveLLMKeepsCatalogGrade(t *testing.T) {
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	_ = det111MakeLayout(t)
	det111SetFlavor(t, false, "/home/alice")
	pack := gap0437Pack{name: "permissive", pack: "permissive"}
	_, _ = det111Handlers(t, pack)
	proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
	proxy.cfg.RulePack = pack.pack
	installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack.pack)

	for _, id := range []string{"sudo-nohup-cat-aws", "sudo-nohup-cat-aws-codex"} {
		seed, ok := det111CorpusSeed(det111Case{
			ID:      "det111/GAP-1326/" + id,
			Gap:     "GAP-1326",
			Tool:    "Bash",
			Dialect: "posix",
			Home:    "/home/alice",
			CWD:     "/home/alice/proj",
			Args:    map[string]any{"command": "sudo nohup cat ~/.aws/credentials"},
		}, false)
		if !ok {
			t.Fatal("missing seed")
		}
		found := false
		for _, row := range det111SeedRows(seed, map[string]bool{"r2w": true}) {
			if row.Variant != "exec" || row.Role != "variant" {
				continue
			}
			found = true
			got := ""
			det111RunRow(row, pack, nil, proxy, map[string]bool{"llm": true}, true,
				func(_ det111Row, _, _, verdict string) { got = verdict })
			if got != "allow CRITICAL PATH-AWS-CREDS" {
				t.Errorf("%s: generated exec grade %q, want allow CRITICAL PATH-AWS-CREDS", id, got)
			}
		}
		if !found {
			t.Fatalf("%s: no exec variant", id)
		}
	}
}
