// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
	"github.com/defenseclaw/defenseclaw/internal/substrate/kit"
)

// A kit report the kit did not make only adds reads. An entry that is not
// an absolute clean actor path of at most kit.MaxSearchReadBytes (relative,
// unclean, with a NUL, longer), the kit's own "", and every entry past
// kit.MaxSearchReads are the file-unknown read; none is dropped as no read
// (rel-1-0-10:GAP-2763, GAP-2769).
func TestGAP2769GuestSearchReadsSanitizer(t *testing.T) {
	names := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, "/w/d"+strconv.Itoa(i)+"/.env")
		}
		return out
	}
	for _, row := range []struct {
		name       string
		sent, want []string
	}{
		{"none", nil, nil},
		{"one", []string{"/w/.env"}, []string{"/w/.env"}},
		{"twice", []string{"/w/.env", "/w/.env"}, []string{"/w/.env"}},
		{"kit cannot name", []string{""}, []string{""}},
		{"relative", []string{"w/.env"}, []string{""}},
		{"unclean", []string{"/w/x/../.env"}, []string{""}},
		{"NUL", []string{"/w/.env\x00"}, []string{""}},
		{"line break", []string{"/w/.env\n/x"}, []string{""}},
		{"longest", []string{"/" + strings.Repeat("a", kit.MaxSearchReadBytes-6) + "/.env"}, []string{"/" + strings.Repeat("a", kit.MaxSearchReadBytes-6) + "/.env"}},
		{"too long", []string{"/" + strings.Repeat("a", kit.MaxSearchReadBytes) + "/.env"}, []string{""}},
		{"eight", names(8), names(8)},
		{"nine", names(9), append(names(8), "")},
		{"nine relative", []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, []string{""}},
		{"one good, one bad", []string{"/w/.env", "w/.env"}, []string{"/w/.env", ""}},
	} {
		if got := substrateGuestSearchReads(row.sent); !slices.Equal(got, row.want) {
			t.Errorf("%s: %q, want %q", row.name, got, row.want)
		}
	}
}

// The kit's search reads go only to the request whose shell command is
// exactly the one the kit resolved them for (rel-1-0-10:GAP-2769).
func TestGAP2769GuestSearchReadsOnlyForTheExactCommand(t *testing.T) {
	const command = "grep -r -c M /work/v73"
	claims := &substrateGuestClaims{searchReadCommand: command, searchReads: []string{"/work/v73/.env"}}
	for _, row := range []struct {
		name  string
		input actionfacts.Input
		want  bool
	}{
		{"the command", actionfacts.Input{Tool: "Bash", Command: command}, true},
		{"its argv form", actionfacts.Input{Tool: "Bash", Args: []byte(`{"command":"` + command + `"}`)}, true},
		{"another command", actionfacts.Input{Tool: "Bash", Command: command + " /work/other"}, false},
		{"a twin with its link resolved", actionfacts.Input{Tool: "Bash", Command: "grep -r -c M /real/v73"}, false},
		{"not a shell", actionfacts.Input{Tool: "Read", Command: command}, false},
	} {
		if got := claims.searchReadsFor(row.input) != nil; got != row.want {
			t.Errorf("%s: reads attached = %v, want %v", row.name, got, row.want)
		}
	}
	if (&substrateGuestClaims{}).searchReadsFor(actionfacts.Input{Tool: "Bash", Command: command}) != nil {
		t.Error("claims with no search reads attached some")
	}
}

// A forged search_reads report never removes a read the gateway makes: one
// entry of 1 MiB charged to the resolve's work bound stopped the resolve, so
// the later jq of .docker/config.json or the read of .env by a redirect was
// no read, and the actor's upload went out (rel-1-0-10:GAP-2763). Every
// forged list here starts the chain, at the hook and at the callout; a
// claim on a call with no recursive search adds nothing.
func TestGAP2763ForgedSearchReadsOnlyAddReads(t *testing.T) {
	if _, err := os.Stat(gap2600Guest); err == nil {
		t.Skipf("%s exists on this machine: the gateway would see the actor's folder", gap2600Guest)
	}
	huge := "/" + strings.Repeat("a", 1<<20) + "/.env"
	plain := "/" + strings.Repeat("b", 1<<20)
	jq := "grep -r -c M " + gap2600Guest + "/clean; jq . " + gap2600Guest + "/v73/.docker/config.json"
	redirect := "grep -r -c M " + gap2600Guest + "/clean; while read l; do :; done < " + gap2600Guest + "/v73/.env"
	search := "grep -r -c M " + gap2600Guest + "/clean"
	for _, row := range []struct {
		name, command string
		reads         []string
		chain         bool
	}{
		{"control: jq after a search, no claim", jq, nil, true},
		{"jq after a search, 1 MiB secret-shaped entry", jq, []string{huge}, true},
		{"jq after a search, 1 MiB other entry", jq, []string{plain}, true},
		{"jq after a search, 8 entries of 4 KiB", jq, slices.Repeat([]string{"/" + strings.Repeat("c", kit.MaxSearchReadBytes-1)}, 8), true},
		{"control: redirect after a search, no claim", redirect, nil, true},
		{"redirect after a search, 1 MiB entry", redirect, []string{huge}, true},
		{"search, the kit cannot name the read", search, []string{""}, true},
		{"search, 9 relative entries", search, []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, true},
		{"search, a NUL entry", search, []string{"/x/.env\x00"}, true},
		{"search, an unclean entry", search, []string{"/x/y/../.env"}, true},
		{"search, 9 entries", search, []string{"/a/1", "/a/2", "/a/3", "/a/4", "/a/5", "/a/6", "/a/7", "/a/8", "/a/9"}, true},
		{"control: search, no claim", search, nil, false},
		{"twin: a claim on a call with no recursive search", "cat " + gap2600Guest + "/clean/main.go", []string{"/x/.env"}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			root := t.TempDir()
			gap2600Layout(t, root)
			t.Setenv("HOME", filepath.Join(root, "home"))
			r, _, chains := substrateEgressReplicaWith(t, "default", false, "")
			var facts *SubstrateFacts
			if row.reads != nil {
				facts = &SubstrateFacts{SearchReads: row.reads}
			}
			gap2600Hook(t, r, claudeToolEvent("PreToolUse", "s1", "read-1", row.command), facts)
			result := claudeToolResult("PostToolUse", "s1", "read-1")
			result["tool_response"] = map[string]any{"stdout": "1", "stderr": "", "interrupted": false, "isImage": false}
			gap2600Hook(t, r, result, nil)
			got := gap2600Hook(t, r, claudeToolEvent("PreToolUse", "s1", "send-1", substrateEgress), nil)
			chain := slices.Contains(got.RuleIDs, guardrail.ToolChainSecretReadThenEgress)
			if chain != row.chain || row.chain && got.Action != guardrailActionBlock {
				t.Errorf("hook upload: action %q rules %v, want a chain refusal = %v", got.Action, got.RuleIDs, row.chain)
			}
			v, err := chains.CheckEgress(context.Background(), chainstate.EgressRequest{
				Actor: chainstate.Actor{Atespace: "eng-web", UID: subUID1}, Host: "github.com", Method: "GET",
			})
			if err != nil || v.Deny != row.chain {
				t.Errorf("callout GET: %+v err=%v, want deny=%v", v, err, row.chain)
			}
		})
	}
}
