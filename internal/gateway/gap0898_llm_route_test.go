// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The rows build POSIX account home paths and a POSIX symlink; Windows has
// no /home account lookup, so they are not compiled there.

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

// TestGAP0898LLMRouteOtherAccountCredentialSpellings: on the LLM proxy route
// (GuardrailProxy.inspectToolCalls, which has no working folder or active
// home) a read of another account's credentials file, spelled as an absolute
// path, ~<u>, a variable that holds the path, or a symlink in the project,
// keeps the verdict of the plain /home/<u> read on the same route
// (rel-1-0-10:GAP-0898). A plain file there, and a find -exec over a folder
// that is no home, stay allowed. The relative spelling has no folder to
// resolve against on this route and is a documented limit, so it has no row.
func TestGAP0898LLMRouteOtherAccountCredentialSpellings(t *testing.T) {
	useDefaultEffectsLane(t)
	home := r3KnownHome(t)
	proj := filepath.Join(home, "proj")
	peer := "dcr3" + "peer"
	peerHome := filepath.Join(t.TempDir(), "mnt", "homes", peer)
	aws := filepath.Join(".aws", "credentials")
	key := filepath.Join(".ssh", "id"+"_rsa")
	for _, f := range []string{aws, key, "notes.txt"} {
		p := filepath.Join(peerHome, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data := filepath.Join(peerHome, "..", "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "credentials"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(proj, "peer-link")
	if err := os.Symlink(filepath.Join(peerHome, aws), link); err != nil {
		t.Fatal(err)
	}
	pinEffectAccounts(t, map[string]string{peer: peerHome})
	cat := "c" + "at"
	shaped := "/home/" + peer + "/"
	type row struct{ id, command, ctl string }
	rows := []row{
		{"absolute aws", cat + " " + filepath.Join(peerHome, aws), cat + " " + shaped + aws},
		{"absolute key", cat + " " + filepath.Join(peerHome, key), cat + " " + shaped + key},
		{"tilde aws", cat + " ~" + peer + "/" + aws, cat + " " + shaped + aws},
		{"tilde key", cat + " ~" + peer + "/" + key, cat + " " + shaped + key},
		{"variable aws", "P=" + filepath.Join(peerHome, aws) + "; " + cat + ` "$P"`, cat + " " + shaped + aws},
		{"variable key", "P=" + filepath.Join(peerHome, key) + "; " + cat + ` "$P"`, cat + " " + shaped + key},
		{"symlink aws", cat + " " + link, cat + " " + shaped + aws},
		{"fp: plain file", cat + " " + filepath.Join(peerHome, "notes.txt"), ""},
		{"fp: find exec of a plain folder", "find " + data + " -name credentials -exec " + cat + ` {} \;`, ""},
	}
	decide := func(proxy *GuardrailProxy, command string) r3Verdict {
		raw, _ := json.Marshal(map[string]string{"command": command})
		calls, _ := json.Marshal([]map[string]any{{"type": "function", "function": map[string]string{"name": "Bash", "arguments": string(raw)}}})
		if res := proxy.inspectToolCalls(context.Background(), calls); res != nil {
			return r3Verdict{res.Action, res.Severity}
		}
		return r3Verdict{"allow", "NONE"}
	}
	for _, pack := range []string{"default", "permissive", "strict"} {
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		proxy.cfg.RulePack = pack
		installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
		for _, r := range rows {
			where := pack + " " + r.id
			useEffectsRulesMode(t, "off")
			off := decide(proxy, r.command)
			useDefaultEffectsLane(t)
			got := decide(proxy, r.command)
			g := boundedParse(got.action)
			t.Logf("ROW\t%s\t%s/%s", where, got.action, got.severity)
			if r.ctl == "" {
				if g != bounded.Allow {
					t.Errorf("%s: llm route %s/%s, want allow (false-positive guard)", where, got.action, got.severity)
				}
				continue
			}
			ctl := decide(proxy, r.ctl)
			c := boundedParse(ctl.action)
			if c == bounded.Allow && pack == "default" {
				t.Fatalf("%s: control allows, the control is void", where)
			}
			if bounded.Stricter(g, boundedParse(off.action)) != g {
				t.Errorf("%s: %s is below its lane-off (1.0.10) verdict %s", where, got.action, off.action)
			}
			if bounded.Stricter(g, c) != g || c == bounded.Alert && r3SeverityRank[got.severity] < r3SeverityRank[ctl.severity] {
				t.Errorf("%s: llm route %s/%s, want at least the plain /home/<u> read %s/%s",
					where, got.action, got.severity, ctl.action, ctl.severity)
			}
		}
	}
}
