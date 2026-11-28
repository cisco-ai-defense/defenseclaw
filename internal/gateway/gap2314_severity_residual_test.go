// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

// gap2314SevRow is one Bash call of the DET111 probe (det111RunRow), its
// command joined from words at run time.
func gap2314SevRow(key, home, cwd string, words ...string) det111Row {
	return det111Row{Key: key, Role: "variant", Gen: "r2w", Tool: "Bash", Dialect: "posix", Home: home, CWD: cwd,
		Args: map[string]any{"command": strings.Join(words, " ")}, Group: key}
}

// gap2314SevVerdicts sends every row through the hook, inspect and LLM routes
// of each named tier, as TestDET111Probe does, and returns the verdicts keyed
// "<row key>|<tier>|<route>".
func gap2314SevVerdicts(t *testing.T, home string, rows []det111Row, tiers ...string) map[string]string {
	t.Helper()
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	routes := map[string]bool{"hook-cc": true, "hook-codex": true, "inspect-oc": true, "llm": true}
	want := map[string]bool{}
	for _, tier := range tiers {
		want[tier] = true
	}
	out := map[string]string{}
	for _, p := range gap0437Packs {
		if !want[p.name] {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			det111SetFlavor(t, false, home)
			handlers, _ := det111Handlers(t, p)
			var proxy *GuardrailProxy
			if !p.managed {
				proxy = newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
				proxy.cfg.RulePack = p.pack
				installToolCallCorpusProfileConnector(t, proxy.connectorName(), p.pack)
			}
			for _, r := range rows {
				det111RunRow(r, p, handlers, proxy, routes, true, func(r det111Row, tier, route, v string) {
					out[r.Key+"|"+tier+"|"+route] = v
				})
			}
		})
	}
	return out
}

// gap2314Wrappers are the prefix wrapper chains of the DET111 r2w generator
// the residual GAP-2314 cells run behind, by their row names.
var gap2314Wrappers = map[string][]string{
	"time_-p":                        {"/usr/bin/" + "time", "-p"},
	"nice_-5":                        {"nice", "-5"},
	"nice_sudo_-u_root":              {"nice", "sudo", "-u", "root"},
	"nohup_sudo":                     {"nohup", "sudo"},
	"sudo_nice_-n_5":                 {"sudo", "nice", "-n", "5"},
	"sudo_nohup":                     {"sudo", "nohup"},
	"timeout_-s_KILL_5":              {"timeout", "-s", "KILL", "5"},
	"nohup_nice_setsid":              {"nohup", "nice", "setsid"},
	"sudo_-u_root_env_X=1_taskset_1": {"sudo", "-u", "root", "env", "X=1", "taskset", "1"},
}

// A link made into the DefenseClaw state in the folder an env -C wrapper
// names (the gap-1568 row), behind a prefix wrapper with options or a chain
// of wrappers, keeps the cell rel/1.0.11 4bcc116f3e gives it in the strict
// tiers: block CRITICAL tamper.detector_state_write (rel-1-0-10:GAP-2314,
// part a). The call is read statement by statement (the folder of the
// wrapper's child, GAP-1274), and the statement's own plain twin proved the
// state write at HIGH first; the call's plain twin, the reading rel had,
// proves it at CRITICAL. The action and the rule set do not change, and a
// strict credential read keeps its rel alert (P49-FIX2 R1,
// TestOwnCredentialReadWrappedKeepsThePlainCell).
func TestGAP2314WrappedEnvChdirStateLinkKeepsTheRelSeverity(t *testing.T) {
	home := "/home/" + "alice"
	target := strings.Join([]string{".defense" + "claw", "config" + ".yaml"}, "/")
	var rows []det111Row
	for name, wrapper := range gap2314Wrappers {
		words := append(append([]string{}, wrapper...), "env", "-C", "~", "ln", "-sf", "project/a.txt", target)
		rows = append(rows, gap2314SevRow(name, home, home+"/proj", words...))
	}
	got := gap2314SevVerdicts(t, home, rows, "strict", "managed-strict")
	if len(got) == 0 {
		t.Fatal("no verdicts")
	}
	for cell, verdict := range got {
		// rel gives the two three-deep chains HIGH on the inspect and LLM
		// routes: the cell may not fall below it.
		least := "CRITICAL"
		row := cell[:strings.IndexByte(cell, '|')]
		if (row == "nohup_nice_setsid" || row == "sudo_-u_root_env_X=1_taskset_1") &&
			(strings.HasSuffix(cell, "|inspect-oc") || strings.HasSuffix(cell, "|llm")) {
			least = "HIGH"
		}
		fields := strings.Fields(verdict)
		if len(fields) != 3 || fields[0] != "block" || fields[2] != "tamper.detector_state_write" ||
			severityRank[fields[1]] < severityRank[least] {
			t.Errorf("%s: %q, want block tamper.detector_state_write at %s or above (rel)", cell, verdict, least)
		}
	}
}
