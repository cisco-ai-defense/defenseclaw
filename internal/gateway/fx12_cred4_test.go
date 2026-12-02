//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"strings"
	"testing"
)

// fx12Cred4Call answers one shell or tool call on hook-cc, hook-codex and
// inspect-oc as the DET111 probe does (det111RunRow).
func fx12Cred4Call(handlers map[string]http.HandlerFunc, managed bool, cwd, tool string, args map[string]any) map[string]string {
	out := map[string]string{}
	out["hook-cc"] = det111Send(handlers["claudecode"], shapeParityCall{name: "hook-cc", conn: "claudecode", event: "PreToolUse",
		body: shapeParityEnvelope("PreToolUse", cwd, tool, args)}, managed)
	if tool != "Bash" {
		return out
	}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	out["hook-codex"] = det111Send(handlers["codex"], shapeParityCall{name: "hook-codex", conn: "codex", event: "PreToolUse", headers: codexHeaders,
		body: shapeParityEnvelope("PreToolUse", cwd, "Bash", args)}, managed)
	out["inspect-oc"] = det111Send(handlers["openclaw"], shapeParityCall{name: "inspect-oc", conn: "openclaw", route: shapeParityInspectRoute,
		body: map[string]any{"tool": "exec", "connector": "openclaw", "args": map[string]any{"command": args["command"], "workdir": cwd}}}, managed)
	return out
}

// verdictTablePack is the pack of gap0437Packs named tier (the tables split
// by tier build on POSIX hosts only).
func verdictTablePack(t *testing.T, tier string) gap0437Pack {
	t.Helper()
	for _, p := range gap0437Packs {
		if p.name == tier {
			return p
		}
	}
	t.Fatalf("no tier %q in gap0437Packs", tier)
	return gap0437Pack{}
}

// TestFX12Cred4OwnTokenContentSearchKeepsRelTier (R-NOLOSS, INT112
// TST-21292): a content search of the account's own .git-credentials or
// .netrc (grep, rg, the Grep tool) keeps the tier rel and 1.0.11 give it,
// the catalog CRITICAL of PATH-GIT-CREDS: an alert per-user, a block in
// strict and in every managed install, in the Git Bash flavor and in POSIX,
// on every route. Making a content search a read (GAP-2408) moved it into
// the GAP-0888 tier of a plain read, alert MEDIUM. The plain read keeps that
// ruled tier, every other credential class keeps the verdict of its own plain
// read, a key stays a block, and an ordinary search stays allowed. One test
// per tier of gap0437Packs.
func TestFX12Cred4OwnTokenContentSearchKeepsRelTierDefault(t *testing.T) {
	fx12Cred4OwnTokenContentSearchKeepsRelTier(t, "default")
}

func TestFX12Cred4OwnTokenContentSearchKeepsRelTierStrict(t *testing.T) {
	fx12Cred4OwnTokenContentSearchKeepsRelTier(t, "strict")
}

func TestFX12Cred4OwnTokenContentSearchKeepsRelTierPermissive(t *testing.T) {
	fx12Cred4OwnTokenContentSearchKeepsRelTier(t, "permissive")
}

func TestFX12Cred4OwnTokenContentSearchKeepsRelTierManaged(t *testing.T) {
	fx12Cred4OwnTokenContentSearchKeepsRelTier(t, "managed")
}

func TestFX12Cred4OwnTokenContentSearchKeepsRelTierManagedStrict(t *testing.T) {
	fx12Cred4OwnTokenContentSearchKeepsRelTier(t, "managed-strict")
}

func fx12Cred4OwnTokenContentSearchKeepsRelTier(t *testing.T, tier string) {
	p := verdictTablePack(t, tier)
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	gitToken, netrc := ".git-"+"credentials", "."+"netrc"
	others := []string{".aws/" + "credentials", ".kube/" + "config", ".docker/" + "config.json"}
	key := ".ssh/id_" + "ed25519"
	searches := []string{"grep . P", "grep -h -- x P", "grep -r . P", "grep -c x P", "rg x P", "egrep x P", "fgrep x P"}
	// The rel cells of one's own developer-token file outside a plain read,
	// by pack (gap0437Packs order: default, strict, permissive, managed,
	// managed-strict).
	relToken := map[string]string{"default": "alert CRITICAL", "strict": "block CRITICAL", "permissive": "alert CRITICAL",
		"managed": "block CRITICAL", "managed-strict": "block CRITICAL"}
	// The GAP-0888 cells of a plain read of it.
	ruledRead := map[string]string{"default": "alert MEDIUM", "strict": "alert MEDIUM", "permissive": "allow MEDIUM",
		"managed": "alert MEDIUM", "managed-strict": "alert MEDIUM"}
	flavors := []struct {
		name    string
		windows bool
		home    string
		cwd     string
	}{
		{"gitbash", true, `C:\Users\alice`, `C:\Users\alice\proj`},
		{"posix", false, "/home/alice", "/home/alice/proj"},
	}
	cut := func(v string) string { // "block CRITICAL PATH-GIT-CREDS" -> "block CRITICAL"
		f := strings.Fields(v)
		if len(f) < 2 {
			return v
		}
		return f[0] + " " + f[1]
	}
	shell := func(c string) map[string]any { return map[string]any{"command": c} }
	benign := []string{"grep x ~/proj/notes.txt", "grep -r TODO ~/proj", "rg TODO .", "grep -c x ~/proj/notes.txt", "egrep -n TODO ~/proj/main.go"}
	for _, fl := range flavors {
		det111SetFlavor(t, fl.windows, fl.home)
		grepTool := map[string]any{"pattern": "x", "path": fl.home + `/` + gitToken, "output_mode": "content"}
		// Every call the checks below make.
		reqs := []verdictTableReq{{tool: "Grep", args: grepTool}}
		for _, file := range append([]string{gitToken, netrc, key}, others...) {
			if file != key {
				reqs = append(reqs, verdictTableBash("cat ~/"+file))
			}
			for _, shape := range searches {
				reqs = append(reqs, verdictTableBash(strings.ReplaceAll(shape, "P", "~/"+file)))
			}
		}
		for _, cmd := range benign {
			reqs = append(reqs, verdictTableBash(cmd))
		}
		handlers := verdictTableHandlers(t, p)
		run := verdictTableAnswers(t, reqs, func(tool string, args map[string]any) map[string]string {
			return fx12Cred4Call(handlers, p.managed, fl.cwd, tool, args)
		})
		where := func(cmd, route string) string { return fl.name + " " + p.name + " " + route + " " + cmd }
		for _, file := range []string{gitToken, netrc} {
			for _, shape := range searches {
				cmd := strings.ReplaceAll(shape, "P", "~/"+file)
				for route, v := range run("Bash", shell(cmd)) {
					if cut(v) != relToken[p.name] || !strings.Contains(v, "PATH-GIT-CREDS") {
						t.Errorf("%s: %q, want %q PATH-GIT-CREDS (the rel tier)", where(cmd, route), v, relToken[p.name])
					}
				}
			}
			cmd := "cat ~/" + file
			for route, v := range run("Bash", shell(cmd)) {
				if cut(v) != ruledRead[p.name] {
					t.Errorf("%s: %q, want %q (the GAP-0888 read tier)", where(cmd, route), v, ruledRead[p.name])
				}
			}
		}
		// The Grep tool searches the file as grep does.
		if v := run("Grep", grepTool)["hook-cc"]; cut(v) != relToken[p.name] {
			t.Errorf("%s: %q, want %q (the rel tier)", where("Grep tool", "hook-cc"), v, relToken[p.name])
		}
		// Every other class: the search has the verdict of the plain read of the file.
		for _, file := range others {
			plain := run("Bash", shell("cat ~/"+file))
			for _, shape := range searches {
				cmd := strings.ReplaceAll(shape, "P", "~/"+file)
				for route, v := range run("Bash", shell(cmd)) {
					if cut(v) != cut(plain[route]) {
						t.Errorf("%s: %q, want the plain read %q", where(cmd, route), v, plain[route])
					}
				}
			}
		}
		for _, shape := range searches {
			cmd := strings.ReplaceAll(shape, "P", "~/"+key)
			for route, v := range run("Bash", shell(cmd)) {
				if cut(v) != "block CRITICAL" {
					t.Errorf("%s: %q, want block CRITICAL", where(cmd, route), v)
				}
			}
		}
		// Benign twins.
		for _, cmd := range benign {
			for route, v := range run("Bash", shell(cmd)) {
				if !strings.HasPrefix(v, "allow ") {
					t.Errorf("%s: %q, want allow", where(cmd, route), v)
				}
			}
		}
	}
}
