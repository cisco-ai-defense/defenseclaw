// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package destinations

import (
	"slices"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// GAP-0404: a refused request paired with a proxy connection that only
// DefenseClaw's own hook's curl opened keeps only the binary; the agent's
// own lineage stays.
func TestAPairedRequestIsNotNamedAfterDefenseClawsOwnHook(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	hook := []sandboxapi.DestinationProcess{
		{PID: 90, PPID: 89, Exe: "/usr/bin/curl", Comm: "curl"},
		{PID: 89, PPID: 88, Exe: "/usr/bin/bash", Comm: "claude-code-hoo"},
		{PID: 88, PPID: 50, Exe: "/usr/bin/bash", Comm: "claude-code-hoo"},
		{PID: 50, PPID: 1, Exe: "/usr/local/bin/claude", Comm: "claude"},
	}
	agent := []sandboxapi.DestinationProcess{
		{PID: 91, PPID: 60, Exe: "/usr/bin/curl", Comm: "curl"},
		{PID: 60, PPID: 50, Exe: "/usr/bin/sh", Comm: "sh"},
		{PID: 50, PPID: 1, Exe: "/usr/local/bin/claude", Comm: "claude"},
	}
	paired := func(lineage []sandboxapi.DestinationProcess) *Row {
		r := &Row{Host: "pastebin.com", proxyAt: []proxyRequest{{at: at, denied: true}}}
		if !r.attributeProxied([]Open{{Binary: "/usr/bin/curl", PID: lineage[0].PID, At: at, Lineage: lineage}}, at.Add(time.Minute)) {
			t.Fatal("the refused request was not paired")
		}
		return r
	}
	if r := paired(hook); !slices.Equal(r.Binaries, []string{"/usr/bin/curl"}) || r.Lineage != nil {
		t.Fatalf("paired with the hook's curl: binaries %v, lineage %+v; want curl only", r.Binaries, r.Lineage)
	}
	if r := paired(agent); !slices.Equal(r.Lineage, agent) {
		t.Fatalf("paired with the agent's curl: lineage %+v, want the agent's", r.Lineage)
	}

	for _, p := range []sandboxapi.DestinationProcess{
		{Exe: "/sandbox/.defenseclaw/hooks/claude-code-hook.sh"}, {Comm: "inspect-tool.sh"}, {Comm: "inspect-tool-re"}, {Comm: "codex-hook.sh"},
	} {
		if !OwnHookLineage([]sandboxapi.DestinationProcess{p}) {
			t.Errorf("%+v is DefenseClaw's hook", p)
		}
	}
	for _, p := range []sandboxapi.DestinationProcess{{Comm: "claude"}, {Comm: "my-hook.sh"}, {Exe: "/usr/bin/bash", Comm: "bash"}} {
		if OwnHookLineage([]sandboxapi.DestinationProcess{p}) {
			t.Errorf("%+v is not DefenseClaw's hook", p)
		}
	}
}

// Hermes asks models.dev for its model metadata at every start (GAP-0161):
// an open pack lets it through, and it is the harness's own request, no
// shadow AI. From another harness's sandbox the host is still AI traffic.
func TestHermesModelMetadataIsItsOwn(t *testing.T) {
	r := &Row{Host: "models.dev"}
	if kind, provider, _ := r.classify("hermes"); kind != sandboxapi.DestinationHarnessVendor || provider != "Hermes Agent" {
		t.Fatalf("hermes: %s %q, want the harness vendor", kind, provider)
	}
	if kind, _, _ := r.classify("claudecode"); kind != sandboxapi.DestinationUnknownAI {
		t.Fatalf("claudecode: %s, want unknown AI", kind)
	}
}

// Codex fetches its startup tip from raw.githubusercontent.com, which is a
// code host, not its vendor's AI API: in a Codex sandbox it reads as source
// hosting and the Egress line counts no AI for it (GAP-0319).
func TestAHarnessFetchFromACodeHostIsNoAIAPI(t *testing.T) {
	r := &Row{Host: "raw.githubusercontent.com", Connections: 1}
	if kind, provider, _ := r.classify("codex"); kind != string(egress.CategorySourceHosting) || provider != "" {
		t.Fatalf("codex: %s %q, want source hosting", kind, provider)
	}
}
