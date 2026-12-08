// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/attach"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/auth"
	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/asks"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
	"github.com/defenseclaw/defenseclaw/internal/substrate/configwatch"
	"github.com/defenseclaw/defenseclaw/internal/substrate/controller"
	"github.com/defenseclaw/defenseclaw/internal/substrate/leader"
	"github.com/defenseclaw/defenseclaw/internal/substrate/setup"
	"github.com/defenseclaw/defenseclaw/internal/substrate/telemetryrelay"
	"github.com/spf13/cobra"
)

// --- consolidated from r12_gap0294_test.go ---

// The gateway's own reload refuses managed_downgrade (config_manager.go);
// a live ConfigMap edit through configwatch must not drop managed_enterprise
// behaviour either, and must not apply a key it reports as restart-only.
func TestGAP0294ManagedDowngradeThroughConfigMap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	boot := &config.Config{DeploymentMode: "managed_enterprise"}
	boot.Substrate.Enabled = true
	w := configwatch.New(path, boot, []byte("boot"))
	oss := "config_version: 9\nsubstrate:\n  enabled: true\n  identity:\n    issuer: https://idp.ate-system.svc\n    audience: defenseclaw\n    token_lifetime_seconds: 300\n"
	w.Fetch = func(context.Context) ([]byte, bool, error) { return []byte(oss), true, nil }
	w.Load = func(string, []byte) (*config.Config, error) {
		c := &config.Config{}
		c.Substrate.Enabled = true
		return c, nil // the edit drops deployment_mode managed_enterprise
	}
	ch := w.Refresh(context.Background())
	if ch.Refused == nil || !strings.Contains(ch.Refused.Error(), "managed_downgrade") || ch.Changed {
		t.Fatalf("a managed downgrade through the ConfigMap was not refused as managed_downgrade: %+v", ch)
	}
	cur, _ := w.Current()
	t.Logf("in force deployment_mode=%q changed=%v restart-only=%v", cur.DeploymentMode, ch.Changed, substrateRestartOnly(boot, cur))
	before := substrateBlocksUnscannedSkills(boot)("claudecode")
	after := substrateBlocksUnscannedSkills(cur)("claudecode")
	if before && !after {
		t.Fatalf("R12: a ConfigMap edit dropped deployment_mode managed_enterprise live: unscanned skills blocked before=%v, after=%v (follower reports deployment_mode as restart-only)", before, after)
	}
}

// TestGAP0297ControllerKeepsBootIdentityAndServices: an audience, token
// lifetime or service edit is restart-only in the controller as in the
// gateway: the rendered policy keeps the boot values, and a warning names
// the keys and the restart.
func TestGAP0297ControllerKeepsBootIdentityAndServices(t *testing.T) {
	boot := &config.Config{}
	boot.Substrate.Enabled = true
	boot.Substrate.Egress.Allow = []string{"github.com"}
	next := &config.Config{}
	next.Substrate = boot.Substrate
	next.Substrate.Identity.Audience = "other-audience"
	next.Substrate.Identity.TokenLifetimeSeconds = 900
	next.Substrate.Egress.Allow = nil
	var sink controllerfakeSink
	live := substrateControllerLiveFunc(boot, false, nil, &sink)
	b, n := live(boot), live(next)
	if n.Settings.Audience != b.Settings.Audience || n.Settings.TokenLifetimeSeconds != b.Settings.TokenLifetimeSeconds ||
		n.Settings.ActorService != b.Settings.ActorService || n.Settings.AdminService != b.Settings.AdminService {
		t.Fatalf("restart-only render inputs applied live: boot %+v next %+v", b.Settings, n.Settings)
	}
	if len(n.Settings.AllowHosts) != 0 {
		t.Fatalf("the live part (egress allow) did not apply: %v", n.Settings.AllowHosts)
	}
	if !strings.Contains(sink.msgs, "substrate.identity") || !strings.Contains(sink.msgs, "deploy/defenseclaw-gateway-leader") {
		t.Fatalf("warning = %q", sink.msgs)
	}
}

type controllerfakeSink struct{ msgs string }

func (s *controllerfakeSink) Emit(e controller.Event) { s.msgs += e.Message + "\n" }

// TestGAP0306ControllerKeepsBootMCPAndProviderHosts: substrate.extproc
// mcp_hosts and the llm_providers hosts change only with the callout and
// the gateway (helm upgrade, restart), so the controller keeps the boot
// ones; a live edit opens no egress the callout does not inspect.
func TestGAP0306ControllerKeepsBootMCPAndProviderHosts(t *testing.T) {
	boot := &config.Config{}
	boot.Substrate.Enabled = true
	boot.Substrate.Extproc.MCPHosts = []string{"mcp.boot.example"}
	next := &config.Config{}
	next.Substrate = boot.Substrate
	next.Substrate.Extproc.MCPHosts = []string{"mcp.boot.example", "mcp.added.example"}
	next.LLMProviders.Custom = append(next.LLMProviders.Custom, config.LLMCustomProvider{Domains: []string{"llm.added.example"}})
	var sink controllerfakeSink
	live := substrateControllerLiveFunc(boot, false, nil, &sink)
	n := live(next)
	for _, h := range append(append([]string{}, n.Settings.MCPHosts...), n.Settings.ProviderHosts...) {
		if strings.Contains(h, "added.example") {
			t.Fatalf("host %s from a live edit is rendered before the callout and gateway take it", h)
		}
	}
	if !strings.Contains(sink.msgs, "substrate.extproc") || !strings.Contains(sink.msgs, "llm_providers") {
		t.Fatalf("warning = %q", sink.msgs)
	}
}

// --- consolidated from substrate_approvals_all_gap0466_test.go ---

// GAP-0466: an administrator could answer another person's ask by ID but
// not list it; approvals --all asks the gateway for every person's pending
// asks (all=1, admin only and audited there), and without --all it asks for
// the caller's own.
func TestApprovalsAllListsEveryonesAsksGAP0466(t *testing.T) {
	var queries []string
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET asks": func(w http.ResponseWriter, r *http.Request) {
			queries = append(queries, r.URL.RawQuery)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"asks":[{"id":"ask-a1","actor":"dc-eng/l4priv","summary":"GET https://example.com/","severity":"MEDIUM"}]}`))
		},
	}}
	useFakeAdmin(t, f)
	out, _, err := runSubstrate(t, newSubstrateApprovalsCmd(), "--all")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ask-a1") {
		t.Errorf("approvals --all output %q", out)
	}
	if _, _, err := runSubstrate(t, newSubstrateApprovalsCmd()); err != nil {
		t.Fatal(err)
	}
	if len(queries) != 2 || queries[0] != "all=1" || queries[1] != "" {
		t.Fatalf("queries %q, want [all=1, \"\"]", queries)
	}
}

// --- consolidated from substrate_approvals_standing_gap0492_test.go ---

// GAP-0492: an approval given with approve --always was listed nowhere
// (approvals --json printed {"asks": []}) and could not be taken back.
// approvals --standing lists it (agent, host, what it covers, who approved
// it and when; --all for an administrator), and revoke NAME HOST takes it
// back. Before the fix approvals had no --standing flag and there was no
// revoke command.
func TestApprovalsStandingAndRevokeGAP0492(t *testing.T) {
	var queries, revoked []string
	gone := false
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET actors": jsonReply(sampleActors()),
		"GET approvals": func(w http.ResponseWriter, r *http.Request) {
			queries = append(queries, r.URL.RawQuery)
			list := []map[string]any{{"atespace": "eng-web", "actor": "fix-tests-1", "host": "registry.example.test", "scope": "host",
				"approved_by": "you", "approved_at": time.Now().Add(-2 * time.Hour), "ask_id": "ask-a1"}}
			if gone {
				list = nil
			}
			jsonReply(map[string]any{"approvals": list})(w, r)
		},
		"DELETE approvals/eng-web/fix-tests-1/registry.example.test": func(w http.ResponseWriter, r *http.Request) {
			revoked = append(revoked, r.URL.Path)
			if gone {
				jsonStatus(http.StatusNotFound, "approval_not_found")(w, r)
				return
			}
			gone = true
			jsonReply(map[string]any{"state": "revoked", "asks": 1, "registration": true})(w, r)
		},
	}}
	useFakeAdmin(t, f)

	out, _, err := runSubstrate(t, newSubstrateApprovalsCmd(), "--standing")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"eng-web/fix-tests-1", "registry.example.test", "every request to the host", "you", "2h", "substrate revoke NAME HOST"} {
		if !strings.Contains(out, want) {
			t.Errorf("approvals --standing output lacks %q:\n%s", want, out)
		}
	}
	out, _, err = runSubstrate(t, newSubstrateApprovalsCmd(), "--standing", "--all", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Approvals []map[string]any `json:"approvals"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil || len(doc.Approvals) != 1 || doc.Approvals[0]["host"] != "registry.example.test" {
		t.Fatalf("approvals --standing --json: %s", out)
	}
	if len(queries) != 2 || queries[0] != "" || queries[1] != "all=1" {
		t.Fatalf("queries %q, want [\"\", all=1]", queries)
	}

	// revoke resolves the name the person gave, like every other command.
	out, _, err = runSubstrate(t, newSubstrateRevokeCmd(), "fix-tests-1", "Registry.Example.Test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Took back the approval of registry.example.test for eng-web/fix-tests-1") {
		t.Errorf("revoke output %q", out)
	}
	if out, _, _ = runSubstrate(t, newSubstrateApprovalsCmd(), "--standing"); !strings.Contains(out, "No approval given with --always is in force.") {
		t.Errorf("approvals --standing after the revoke: %q", out)
	}
	// Nothing left to take back: a refusal (exit 3) that says where to look.
	_, _, err = runSubstrate(t, newSubstrateRevokeCmd(), "eng-web/fix-tests-1", "registry.example.test")
	if err == nil || cliusage.ExitCode(err) != substrateExitRefused || !strings.Contains(err.Error(), "approvals --standing") {
		t.Fatalf("second revoke: %v (exit %d)", err, cliusage.ExitCode(err))
	}
	if len(revoked) != 2 {
		t.Fatalf("revoke calls %v", revoked)
	}
}

// --- consolidated from substrate_ask_closed_gap0526_test.go ---

// substrate-1 GAP-0526: a crash closed the actor's pending ask with no
// record of the closure. The leader now relays one ask_closed record per
// closed ask with the reason code (a gateway replica audits and posts it),
// and the ask's note names the code.
func TestGAP0526CrashClosedAskIsRelayedWithItsReason(t *testing.T) {
	store := asks.NewMemory()
	ctx := context.Background()
	opened, _ := store.OpenAsk(ctx, asks.Ask{Atespace: "eng-web", Actor: "a1", UID: wireUID1, OwnerID: "o", Host: "x.example.org", Unattended: true})
	relay := &telemetryrelay.Store{}
	h := substrateLifecycleClosesAsks(func(context.Context, chainstate.LifecycleEvent) (chainstate.LifecycleResult, error) {
		return chainstate.LifecycleResult{}, nil
	}, store, nil, relay)
	if _, err := h(ctx, chainstate.LifecycleEvent{Actor: chainstate.Actor{Atespace: "eng-web", UID: wireUID1}, Event: chainstate.LifecycleCrashed}); err != nil {
		t.Fatal(err)
	}
	got, err := relay.Take(ctx, telemetryrelay.TakeRequest{Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 1 {
		t.Fatalf("relayed %d records, want one ask_closed: %+v", len(got.Records), got.Records)
	}
	r := got.Records[0]
	if r.Kind != telemetryrelay.KindAskClosed || r.AskID != opened.ID || r.Reason != telemetryrelay.AskClosedActorCrashed ||
		r.Host != "x.example.org" || !r.Unattended || r.Actor != "a1" {
		t.Fatalf("relayed %+v", r)
	}
	list, _ := store.List(ctx, asks.ListRequest{All: true})
	if len(list) != 1 || list[0].State != asks.StateExpired || !strings.Contains(list[0].Note, "actor_crashed") {
		t.Fatalf("closed ask %+v", list)
	}
}

// --- consolidated from substrate_asks_inline_gap0483_test.go ---

// TestSubstrateAsksPendingFindsTheAttachedAgentsAskGAP0483: the gateway
// lists an ask with its atespace and the actor's bare name apart (askView
// in internal/gateway/substrate_asks.go), and the attached launcher shows
// it on its row as atespace/name. Before the fix the launcher compared the
// bare name with atespace/name, so no ask ever reached the pane and
// Ctrl-\ did nothing; the ask was only in `substrate approvals`. An ask of
// the same name in another atespace, of another agent, or with no
// atespace is still never shown (GAP-0112).
func TestSubstrateAsksPendingFindsTheAttachedAgentsAskGAP0483(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/substrate/asks" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"asks":[
			{"id":"ask-1","atespace":"dc-eng","actor":"claude-b66c97d1","kind":"egress","host":"example.com","summary":"GET example.com","state":"pending","created":"2026-11-17T18:49:56Z"},
			{"id":"ask-2","atespace":"dc-other","actor":"claude-b66c97d1","kind":"egress","host":"example.com","summary":"GET example.com","state":"pending"},
			{"id":"ask-3","atespace":"dc-eng","actor":"codex-0a1b2c3d","kind":"egress","host":"example.com","summary":"GET example.com","state":"pending"},
			{"id":"ask-4","actor":"claude-b66c97d1","kind":"egress","host":"example.com","summary":"GET example.com","state":"pending"}]}`)
	}))
	defer srv.Close()
	cl, err := api.New(api.Options{Base: srv.URL, Token: func(context.Context) (string, error) { return "tok", nil }})
	if err != nil {
		t.Fatal(err)
	}
	target := attach.Target{Atespace: "dc-eng", Name: "claude-b66c97d1"}
	got, err := substrateAsks{cl}.Pending(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "ask-1" || got[0].Actor != target.String() || got[0].Summary != "GET example.com" {
		t.Fatalf("the attached agent's asks: %+v (want only ask-1, actor %s)", got, target)
	}
}

// --- consolidated from substrate_callout_leader_gap0505_test.go ---

// GAP-0505 (lead ruling on the RBAC exception): only the controller reads
// the egress callout slot, so it publishes each read to the leader, and the
// gateways read it there. The controller may publish and not read the
// gateways' view; the callout may do neither; the gateways may read.
func TestSubstrateLeaderCalloutPermissionsGAP0505(t *testing.T) {
	const (
		gw   = "spiffe://cluster.local/ns/dc/sa/defenseclaw-gateway"
		co   = "spiffe://cluster.local/ns/dc/sa/defenseclaw-callout"
		ctlr = "spiffe://cluster.local/ns/dc/sa/defenseclaw-controller"
	)
	p := substrateLeaderPermissions([]string{gw}, []string{co}, []string{ctlr})
	for _, tc := range []struct {
		peer, method string
		want         bool
	}{
		{ctlr, leader.MethodCalloutPublish, true},
		{ctlr, leader.MethodCalloutStatus, false},
		{co, leader.MethodCalloutPublish, false},
		{co, leader.MethodCalloutStatus, false},
		{gw, leader.MethodCalloutStatus, true},
		{"spiffe://cluster.local/ns/other/sa/default", leader.MethodCalloutPublish, false},
	} {
		if got := p.Allows(tc.peer, tc.method); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.peer, tc.method, got, tc.want)
		}
	}
}

// GAP-0553: the gateways' "*" on the leader does not reach the controller's
// publish of the egress callout report, so a gateway cannot tell every
// replica the slot is DefenseClaw's. An identity named for both roles
// still publishes; the gateways keep their other methods.
func TestGatewayCannotPublishTheCalloutReportGAP0553(t *testing.T) {
	const (
		gw   = "spiffe://cluster.local/ns/dc/sa/defenseclaw-gateway"
		ctlr = "spiffe://cluster.local/ns/dc/sa/defenseclaw-controller"
		both = "spiffe://cluster.local/ns/dc/sa/defenseclaw"
	)
	p := substrateLeaderPermissions([]string{gw, both}, nil, []string{ctlr, both})
	for _, tc := range []struct {
		peer, method string
		want         bool
	}{
		{gw, leader.MethodCalloutPublish, false},
		{gw, leader.MethodCalloutStatus, true},
		{gw, leader.MethodRegistrationWrite, true},
		{gw, leader.MethodChainObserve, true},
		{ctlr, leader.MethodCalloutPublish, true},
		{both, leader.MethodCalloutPublish, true},
		{both, leader.MethodCalloutStatus, true},
	} {
		if got := p.Allows(tc.peer, tc.method); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.peer, tc.method, got, tc.want)
		}
	}
}

// --- consolidated from substrate_chart_gap1174_test.go ---

// substrate-1:GAP-1174: helm keeps a rollback whose pre-rollback hook failed
// as a pending-rollback revision, whatever made the hook fail. The chart
// README says every failed pre-rollback hook prints how to clear it; a hook
// that could not build its Kubernetes client printed only the error.
func TestGAP1174PreRollbackKubeSetupFailureCarriesTheRecovery(t *testing.T) {
	plan := setup.ChartPlan{Schema: setup.PlanSchema, Release: "dc", Namespace: "defenseclaw-system", StoreSchema: 1,
		SubstrateNamespace: "ate-system", API: setup.PlanAPI{Address: "api.ate-system.svc:443"}, ActorHost: "actor.example",
		Editors: []string{"system:serviceaccount:defenseclaw-system:defenseclaw-hooks"}, StoreStateConfigMap: "defenseclaw-store-state",
		CredentialProvider: setup.CredentialProvider{SecretsNamespace: "defenseclaw-actor-secrets"}}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	planFile := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Not in a pod: NewInClusterKube fails before any API call.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	oldPlan, oldKube := substrateChartPlan, substrateChartKubeDir
	t.Cleanup(func() { substrateChartPlan, substrateChartKubeDir = oldPlan, oldKube })
	substrateChartPlan, substrateChartKubeDir = planFile, filepath.Join(dir, "kube")

	var step *cobra.Command
	for _, c := range substrateChartCmd.Commands() {
		if c.Name() == "pre-rollback" {
			step = c
		}
	}
	if step == nil {
		t.Fatal("substrate-chart has no pre-rollback step")
	}
	var out bytes.Buffer
	oldCtx := step.Context()
	step.SetOut(&out)
	step.SetContext(context.Background())
	t.Cleanup(func() { step.SetOut(nil); step.SetContext(oldCtx) })
	err = step.RunE(step, nil)
	if err == nil {
		t.Fatal("pre-rollback succeeded without a Kubernetes client")
	}
	for _, want := range []string{"not in a Kubernetes pod", "pending-rollback", "helm -n defenseclaw-system rollback dc N",
		"helm -n defenseclaw-system history dc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("pre-rollback error lacks %q: %v", want, err)
		}
	}
}

// --- consolidated from substrate_checkpoint_gap0410_test.go ---

// GAP-0410: after checkpoint saves a restore point in the agent, it has the
// cluster store a snapshot of the agent, so the restore point survives a
// crash of its worker. When the cluster cannot, the person is told the
// restore point is lost on a crash; a failed snapshot is an error.
func TestGAP0410CheckpointHasTheClusterStoreASnapshot(t *testing.T) {
	for name, tc := range map[string]struct {
		h       func(http.ResponseWriter, *http.Request)
		kept    bool
		note    string
		wantErr bool
	}{
		"stored":                 {h: jsonReply(map[string]any{"atespace": "eng-web", "name": "fix-tests-1", "state": "running", "snapshot_generation": 2}), kept: true},
		"stored, start pending":  {h: jsonReply(map[string]any{"atespace": "eng-web", "name": "fix-tests-1", "state": "suspended"}), kept: true, note: "defenseclaw substrate connect fix-tests-1"},
		"stored, no worker":      {h: jsonReply(map[string]any{"atespace": "eng-web", "name": "fix-tests-1", "state": "suspended", "resume_error": "no_worker"}), kept: true, note: "no free worker"},
		"gateway without route":  {kept: false, note: "lost if the agent's worker crashes"},
		"agent stopped meantime": {h: jsonStatus(http.StatusConflict, "not_running"), note: "lost if it crashes"},
		"snapshot failed":        {h: jsonStatus(http.StatusBadGateway, "snapshot_failed"), wantErr: true},
		"may be suspended":       {h: jsonStatus(http.StatusBadGateway, "snapshot_failed_may_be_suspended"), wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){}}
			if tc.h != nil {
				f.h["POST actors/eng-web/fix-tests-1/snapshot"] = tc.h
			}
			useFakeAdmin(t, f)
			s, err := substrateOpen(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			kept, note, err := substrateKeepSnapshot(context.Background(), s, api.Actor{Atespace: "eng-web", Name: "fix-tests-1"}, "3")
			if kept != tc.kept || (err != nil) != tc.wantErr || !strings.Contains(note, tc.note) {
				t.Fatalf("kept %v note %q err %v", kept, note, err)
			}
			if tc.wantErr && (!strings.Contains(err.Error(), "restore point 3 is saved in the agent") || !errors.Is(err, errSubstrateNotKept) || (name == "may be suspended") != strings.Contains(err.Error(), "fix-tests-1 may be suspended now")) {
				t.Fatalf("error %v does not say the restore point itself is saved", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "POST actors/eng-web/fix-tests-1/snapshot") {
				t.Fatalf("calls %v", f.calls)
			}
		})
	}
}

// --- consolidated from substrate_crash_asks_gap0526_test.go ---

// GAP-0526 (J20, E16): the leader closed a crashed actor's open ask, but
// nothing recorded why: no log line named the crash or the closure, and the
// decision had no reason code. Each closing event (crashed, reverted,
// deleted) now logs the event and every ask it closed with its reason code,
// and the closed ask's decision (the record an answer leaves) carries the
// code. A suspend closes nothing and logs nothing.
func TestLifecycleRecordsTheAsksItClosesGAP0526(t *testing.T) {
	for _, c := range []struct{ event, code string }{
		{chainstate.LifecycleCrashed, "actor_crashed"},
		{chainstate.LifecycleReverted, "actor_reverted"},
		{chainstate.LifecycleDeleted, "actor_deleted"},
	} {
		t.Run(c.event, func(t *testing.T) {
			store := asks.NewMemory()
			ctx := context.Background()
			open, err := store.OpenAsk(ctx, asks.Ask{Atespace: "dc-ops", Actor: "gv-1", UID: wireUID1, OwnerID: "ctr1", Host: "example.com"})
			if err != nil {
				t.Fatal(err)
			}
			var log strings.Builder
			h := substrateLifecycleClosesAsks(func(context.Context, chainstate.LifecycleEvent) (chainstate.LifecycleResult, error) {
				return chainstate.LifecycleResult{}, nil
			}, store, &log, nil)
			ev := func(kind string) chainstate.LifecycleEvent {
				return chainstate.LifecycleEvent{Actor: chainstate.Actor{Atespace: "dc-ops", UID: wireUID1}, Event: kind}
			}
			if _, err := h(ctx, ev(chainstate.LifecycleSuspended)); err != nil || log.Len() != 0 || len(store.Pending()) != 1 {
				t.Fatalf("suspend: err %v, log %q, pending %v", err, log.String(), store.Pending())
			}
			if _, err := h(ctx, ev(c.event)); err != nil {
				t.Fatal(err)
			}
			if p := store.Pending(); len(p) != 0 {
				t.Fatalf("the ask stays pending: %v", p)
			}
			for _, want := range []string{"lifecycle " + c.event, "closed 1 open ask(s) (" + c.code + ")", "ask " + open.ID + " of dc-ops/gv-1 (example.com) closed", "reason " + c.code} {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log %q lacks %q", log.String(), want)
				}
			}
			ds, err := store.Decisions(ctx, asks.ListRequest{OwnerID: "ctr1"})
			if err != nil || len(ds) != 1 {
				t.Fatalf("decisions %+v, %v; want one", ds, err)
			}
			if d := ds[0]; d.Verdict != asks.StateExpired || d.Event != c.code || d.Tool != "example.com" || d.Reason == "" {
				t.Fatalf("decision %+v, want expired with event %s", d, c.code)
			}
		})
	}
}

// --- consolidated from substrate_crash_gap0410_test.go ---

func crashedActors() map[string]any {
	return map[string]any{"actors": []map[string]any{
		{"atespace": "eng-web", "name": "fix-tests-1", "uid": "u1", "profile": "eng", "connector": "claudecode",
			"created_at": time.Now().Add(-5 * time.Minute), "state": "crashed", "unattended": true},
	}}
}

// GAP-0410: status shows a crashed agent as crashed with the way back.
func TestGAP0410StatusShowsACrash(t *testing.T) {
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){"GET actors": jsonReply(crashedActors())}})
	out, _, err := runSubstrate(t, newSubstrateStatusCmd(), "fix-tests-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "crashed") || !strings.Contains(out, "defenseclaw substrate undo fix-tests-1") {
		t.Fatalf("status of a crashed agent:\n%s", out)
	}
	if strings.Contains(out, "Come back: defenseclaw substrate connect") {
		t.Fatalf("status sends the person to connect to a crashed agent:\n%s", out)
	}
}

// GAP-0410, GAP-0420: connect, logs and pull of a crashed agent say it
// crashed and how to get it back, instead of "the cluster is full" or a
// hang.
func TestGAP0410CommandsOnACrashedAgentSaySo(t *testing.T) {
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){"GET actors": jsonReply(crashedActors())}})
	for name, run := range map[string]func() error{
		"connect": func() error { _, _, err := runSubstrate(t, newSubstrateConnectCmd(), "fix-tests-1"); return err },
		"logs":    func() error { _, _, err := runSubstrate(t, newSubstrateLogsCmd(), "fix-tests-1"); return err },
		"pull":    func() error { _, _, err := runSubstrate(t, newSubstratePullCmd(), "fix-tests-1"); return err },
	} {
		err := run()
		if err == nil || !strings.Contains(err.Error(), "crashed") || !strings.Contains(err.Error(), "defenseclaw substrate undo fix-tests-1") {
			t.Errorf("%s of a crashed agent: %v", name, err)
		}
	}
}

// GAP-0410: undo of a crashed agent asks the gateway to bring it back first
// (before, it ran the restore in the crashed actor and failed with a raw
// 503 AssignWorker prerequisite).
func TestGAP0410UndoRecoversACrashedAgent(t *testing.T) {
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET actors": jsonReply(crashedActors()),
		"POST actors/eng-web/fix-tests-1/recover": jsonReply(map[string]any{"atespace": "eng-web", "name": "fix-tests-1", "state": "running"}),
	}}
	useFakeAdmin(t, f)
	_, errOut, _ := runSubstrate(t, newSubstrateUndoCmd(), "fix-tests-1", "--yes")
	recovered := false
	f.mu.Lock()
	for _, c := range f.calls {
		recovered = recovered || strings.HasPrefix(c, "POST actors/eng-web/fix-tests-1/recover")
	}
	f.mu.Unlock()
	if !recovered || !strings.Contains(errOut, "back at its last snapshot") {
		t.Fatalf("undo did not bring the crashed agent back (calls %v, stderr %q)", f.calls, errOut)
	}
}

// GAP-0420: status of a crashed headless task says the task was lost and,
// on a computer without its record, where undo starts it again and how to
// re-run it.
func TestGAP0420StatusOfACrashedTaskSaysReRunIt(t *testing.T) {
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){"GET actors": jsonReply(crashedActors())}})
	out, _, err := runSubstrate(t, newSubstrateStatusCmd(), "fix-tests-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "lost in the crash") || !strings.Contains(out, "on the computer that started it") || !strings.Contains(out, "defenseclaw substrate run claude --task") {
		t.Fatalf("status of a crashed task:\n%s", out)
	}
}

// GAP-0410: undo of an agent that came back from its crash at its
// template's start (no snapshot of its own was stored) says plainly that
// the folder is lost and how to start again, instead of failing with "exit
// 91: /work/proj-a does not exist in the actor" (IB5-E2, TST-2648).
func TestGAP0410UndoSaysPlainlyWhenTheFolderIsLost(t *testing.T) {
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET actors": jsonReply(crashedActors()),
		"POST actors/eng-web/fix-tests-1/recover": jsonReply(map[string]any{"atespace": "eng-web", "name": "fix-tests-1", "state": "running", "recovered_from": "template"}),
	}}
	useFakeAdmin(t, f)
	_, _, err := runSubstrate(t, newSubstrateUndoCmd(), "fix-tests-1", "--yes")
	if err == nil {
		t.Fatal("undo of an agent whose folder is gone reported success")
	}
	msg := err.Error()
	for _, want := range []string{"crashed before the cluster stored a snapshot", "lost", "nothing to undo to", "defenseclaw substrate run <agent>", "defenseclaw substrate delete fix-tests-1"} {
		if !strings.Contains(msg, want) {
			t.Errorf("undo error lacks %q:\n%s", want, msg)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, "/attach") {
			t.Fatalf("undo still ran the restore in the agent (calls %v)", f.calls)
		}
	}
}

// --- consolidated from substrate_doctor_bundles_gap0429_test.go ---

// GAP-0429: after the anchors Secret is replaced with another key, every
// stage bundle stops verifying and its atespaces fall back. The controller
// writes only an alert event; doctor, as an administrator, must name the
// stages and fail. A non-administrator (403), a cluster with bundles off
// (501) and an older cluster (404) get no row at all.
func TestGAP0429DoctorFailsWhenStageBundlesNoLongerVerify(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantExit int
		want     []string
		notWant  []string
	}{
		{
			name:     "anchors replaced: both stages fail to verify",
			body:     `{"stages":{"s-803aa76cb2":{},"s-f2beeb1201":{}},"problems":[{"stage":"s-803aa76cb2","code":"signature_invalid","error":"x"},{"stage":"s-f2beeb1201","code":"signature_invalid","error":"x"}]}`,
			wantExit: 1,
			want: []string{"fail  policy_bundles", "2 of 2 stage(s) no longer verify", "s-803aa76cb2 (signature_invalid)",
				"not ready: 1 problem(s)", "policy_bundles: apply a bundle signed by a key of the bundle-anchors Secret"},
		},
		{
			name: "every stage verifies",
			body: `{"stages":{"canary":{},"all":{}},"receipts":[]}`,
			want: []string{"ok    policy_bundles", "each of 2 stage(s) verifies", "the cluster components were not checked"},
		},
		{
			name: "no bundle applied",
			body: `{"stages":{}}`,
			want: []string{"ok    policy_bundles", "no policy bundle is applied"},
		},
		{
			name: "no anchors and nothing applied",
			body: `{"stages":{},"anchors_error":"bundle anchor_missing: no trust anchor file"}`,
			want: []string{"warn  policy_bundles", "cannot read its bundle trust anchors", "the cluster components were not checked"},
		},
		{name: "not an administrator", status: 403, notWant: []string{"policy_bundles"}},
		{name: "bundles off", status: 501, notWant: []string{"policy_bundles"}},
		{name: "older cluster", status: 404, notWant: []string{"policy_bundles"}},
		{name: "store unavailable", status: 503, want: []string{"warn  policy_bundles", "could not be read", "the cluster components were not checked"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubAdminFake(t)
			if tc.status != 0 {
				f.statusStatus = tc.status
			}
			f.statusBody = tc.body
			c := f.context()
			subAdminSeams(t, func() (*substrateSession, error) { return f.session(t, c), nil }, nil)
			out, _, err := runSubAdmin(newSubstrateDoctorCmd())
			if got := cliusage.ExitCode(err); (err == nil && tc.wantExit != 0) || (err != nil && got != tc.wantExit) {
				t.Fatalf("exit %d (err %v), want %d\n%s", got, err, tc.wantExit, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(out, w) {
					t.Errorf("output has %q:\n%s", w, out)
				}
			}
		})
	}
}

// --- consolidated from substrate_doctor_bundles_gap0437_test.go ---

// GAP-0437: policy_bundles fails when the bundle pulled for an OCI stage was
// refused and warns while one is not pulled yet; a pulled, applied stage is
// OK as before.
func TestGAP0437DoctorBundlesOCIStages(t *testing.T) {
	const ref = `"ref":"registry.example.com/p@sha256:ab"`
	cases := []struct {
		name     string
		body     string
		wantExit int
		want     []string
	}{
		{name: "refused", wantExit: 1,
			body: `{"stages":{"prod":{}},"oci":[{"stage":"prod",` + ref + `,"state":"processed","result":"refused","code":"key_unknown"}]}`,
			want: []string{"fail  policy_bundles", "refused for stage(s) prod (key_unknown)", "keep their last verified bundle"}},
		{name: "pending",
			body: `{"stages":{},"oci":[{"stage":"prod",` + ref + `,"state":"pending"}]}`,
			want: []string{"warn  policy_bundles", "stage(s) prod is not pulled yet", "the cluster components were not checked"}},
		{name: "applied",
			body: `{"stages":{"prod":{}},"oci":[{"stage":"prod",` + ref + `,"state":"processed","result":"applied"}]}`,
			want: []string{"ok    policy_bundles", "the active bundle of each of 1 stage(s) verifies"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubAdminFake(t)
			f.statusBody = tc.body
			c := f.context()
			subAdminSeams(t, func() (*substrateSession, error) { return f.session(t, c), nil }, nil)
			out, _, err := runSubAdmin(newSubstrateDoctorCmd())
			if got := cliusage.ExitCode(err); (err == nil && tc.wantExit != 0) || (err != nil && got != tc.wantExit) {
				t.Fatalf("exit %d (err %v), want %d\n%s", got, err, tc.wantExit, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

// --- consolidated from substrate_doctor_callout_gap0496_test.go ---

// GAP-0496 (J32 shape): another callout holds Substrate's egress slot.
// Without substrate.extproc.enabled: false the callout check fails and its
// fix line says to remove the other callout or keep it with the callout off
// (setup refuses while it is in the file, so "run setup" alone is wrong).
// With the callout off on purpose, doctor no longer fails on it: a warning
// that names the protections that are off.
func TestGAP0496CalloutOffOnPurposeIsAWarningWithTheRightFix(t *testing.T) {
	fakeKubectl(t, nil)
	other := strings.Replace(fleetInstallOK, "defenseclaw-system/defenseclaw-callout:9443", "default/other-callout:9443", 1)
	kf := &substrateClusterFlags{installFile: writeInstall(t, other), namespace: "defenseclaw-system", substrateNS: "ate-system"}
	row := func() substrateCheck {
		t.Helper()
		for _, c := range doctorKubeChecks(t.Context(), kf) {
			if c.ID == "cluster.callout_registered" {
				return c
			}
		}
		t.Fatal("no callout_registered row")
		return substrateCheck{}
	}

	on := row()
	if on.Status != doctorFail || !strings.Contains(on.Fix, "remove the other callout") || !strings.Contains(on.Fix, "substrate.extproc.enabled: false") {
		t.Errorf("callout on, other callout in the slot: %+v", on)
	}

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("substrate:\n  enabled: true\n  extproc:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kf.configFile = cfg
	off := row()
	if off.Status != doctorWarn || !strings.Contains(off.Summary, "substrate.extproc.enabled: false") ||
		!strings.Contains(off.Summary, "ask hosts") || !strings.Contains(off.Summary, "other-callout") {
		t.Errorf("callout off on purpose: %+v", off)
	}
	if strings.Contains(off.Fix, "setup --install-file FILE, then") && !strings.Contains(off.Fix, "off on purpose") {
		t.Errorf("callout off: the fix line still says to run setup: %q", off.Fix)
	}
}

// --- consolidated from substrate_doctor_clean_gap0575_test.go ---

// GAP-0575 (GAP-0568 P4): doctor printed a check's summary raw, while
// verify cleans it; the group_forms row carries config values and a token
// group, so an ESC in one reached the terminal.
func TestGAP0575DoctorRowsAreCleaned(t *testing.T) {
	var b bytes.Buffer
	printSubstrateDoctor(&b, substrateDoctorReport{Checks: []substrateCheck{
		{ID: "group_forms", Status: doctorWarn, Summary: "profile eng matches \x1b[2Jgroup names", Fix: "write \x1b]0;x\x07them"},
	}})
	if strings.ContainsAny(b.String(), "\x1b\x07") {
		t.Errorf("doctor printed control characters: %q", b.String())
	}
}

// --- consolidated from substrate_doctor_globs_gap0506_test.go ---

// GAP-0506 (J35 shape): a match.substrate glob meets an atespace that holds
// actors and that DefenseClaw neither created nor lists, so the profile does
// not apply there (E3). Only the controller said so, once per actor; doctor
// now has a warning row for it, naming the atespace, the glob and the fix.
// A launcher atespace the glob meets, and an atespace listed by name, are
// not reported.
func TestGAP0506DoctorWarnsWhenAGlobMeetsAForeignAtespace(t *testing.T) {
	fakeKubectl(t, nil)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	body := "substrate:\n  launcher_atespaces:\n    eng: [eng-web]\n" +
		"guardrail:\n  profile_assignments:\n" +
		"    - profile: eng\n      match:\n        substrate:\n          atespaces: [\"eng-*\", \"*-team\", data-team]\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	kf := &substrateClusterFlags{installFile: writeInstall(t, fleetInstallOK), namespace: "defenseclaw-system", substrateNS: "ate-system", configFile: cfg}
	var rows []substrateCheck
	for _, c := range doctorKubeChecks(t.Context(), kf) {
		if c.ID == "cluster.atespace_globs" {
			rows = append(rows, c)
		}
	}
	if len(rows) != 1 || rows[0].Status != doctorWarn || !strings.Contains(rows[0].Summary, "atespace other-team matches the glob *-team") || rows[0].Fix == "" {
		t.Fatalf("glob rows = %+v, want one warning for other-team", rows)
	}
	for _, not := range []string{"eng-web", "data-team"} {
		if strings.Contains(rows[0].Summary, "atespace "+not+" ") {
			t.Errorf("%s was reported: %+v", not, rows[0])
		}
	}
}

// --- consolidated from substrate_doctor_groups_gap0568_test.go ---

// gap0568Rows runs the cluster doctor checks on a config.yaml whose ops
// profile is assigned to groups, and returns the group_forms rows.
func gap0568Rows(t *testing.T, groups string, run func(kf *substrateClusterFlags) []substrateCheck) []substrateCheck {
	t.Helper()
	fakeKubectl(t, nil)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	body := "substrate:\n  launcher_atespaces:\n    eng: [eng-web]\n" +
		"guardrail:\n  default_profile: eng\n  profile_assignments:\n" +
		"    - profile: ops\n      match:\n        groups: [" + groups + "]\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	kf := &substrateClusterFlags{installFile: writeInstall(t, fleetInstallOK), namespace: "defenseclaw-system", substrateNS: "ate-system", configFile: cfg}
	var rows []substrateCheck
	for _, c := range run(kf) {
		if c.ID == "cluster.group_forms" {
			rows = append(rows, c)
		}
	}
	return rows
}

// GAP-0568 (E4 J15 one-sided shape): the ops assignment named a group by
// its Keycloak id next to a group name. Tokens carry one form, so the id
// matched nobody and the contractor got the default profile, while doctor
// said ready for agents. Doctor now warns, naming the profile; this config
// alone shows it (verify prints the same line).
func TestGAP0568AssignmentMixingGroupIDsAndNamesIsFlagged(t *testing.T) {
	rows := gap0568Rows(t, "dc-r102-admins, 3f2a6c1e-9b4d-4c2a-8e7f-1a2b3c4d5e6f", func(kf *substrateClusterFlags) []substrateCheck {
		return doctorKubeChecks(t.Context(), kf)
	})
	if len(rows) != 1 || rows[0].Status != doctorWarn || !strings.Contains(rows[0].Summary, "profile ops") ||
		!strings.Contains(rows[0].Summary, "group ids: 3f2a6c1e-9b4d-4c2a-8e7f-1a2b3c4d5e6f") || rows[0].Fix == "" {
		t.Fatalf("group_forms rows = %+v, want one warning for profile ops", rows)
	}
	// One form throughout, with no token to compare: nothing to say.
	if rows := gap0568Rows(t, "dc-r102-admins, dc-r102-contractors", func(kf *substrateClusterFlags) []substrateCheck {
		return doctorKubeChecks(t.Context(), kf)
	}); len(rows) != 0 {
		t.Errorf("names only, no token: %+v", rows)
	}
}

// GAP-0568: with a signed-in token the form the sign-in server sends is
// known. An assignment written only in ids while tokens carry names (or the
// reverse) is flagged with the claim's real form and an example.
func TestGAP0568AssignmentInAnotherFormThanTheTokenIsFlagged(t *testing.T) {
	rows := gap0568Rows(t, "3f2a6c1e-9b4d-4c2a-8e7f-1a2b3c4d5e6f", func(kf *substrateClusterFlags) []substrateCheck {
		return doctorKubeChecks(t.Context(), kf, "dc-r102-admins", "dc-r102-contractors")
	})
	if len(rows) != 1 || !strings.Contains(rows[0].Summary, "profile ops matches group ids") ||
		!strings.Contains(rows[0].Summary, "sends group names (such as dc-r102-admins)") {
		t.Fatalf("ids vs names: %+v", rows)
	}
	rows = gap0568Rows(t, "dc-r102-contractors", func(kf *substrateClusterFlags) []substrateCheck {
		return doctorKubeChecks(t.Context(), kf, "/dc/dc-r102-admins")
	})
	if len(rows) != 1 || !strings.Contains(rows[0].Summary, "sends group paths") {
		t.Fatalf("names vs paths: %+v", rows)
	}
	if rows := gap0568Rows(t, "dc-r102-contractors", func(kf *substrateClusterFlags) []substrateCheck {
		return doctorKubeChecks(t.Context(), kf, "dc-r102-admins")
	}); len(rows) != 0 {
		t.Errorf("same form: %+v", rows)
	}
}

// --- consolidated from substrate_egress_gap0497_test.go ---

const otherCalloutInfo = `{"sign_in":"oidc","attach":true,"egress_callout":{"state":"other","fail_mode":"closed",` +
	`"checks_off":["ask hosts","URL rules","egress feeds","secret and DLP scans","body and MCP inspection","tool chains at egress"]}}`

// GAP-0497 (J32 doctor-explains): with another callout in Substrate's egress
// slot the user doctor printed "ready for agents". At base it has no
// egress_callout row and ignores /info's member. Now the row fails, says
// another callout is in place and which protections are off.
func TestGAP0497DoctorSaysAnotherCalloutIsInPlace(t *testing.T) {
	for _, tc := range []struct {
		name, info string
		exit       int
		want       []string
		notWant    []string
	}{
		{"other", otherCalloutInfo, 1,
			[]string{"fail  egress_callout", "another egress callout is in place of DefenseClaw's", "ask hosts", "URL rules", "secret and DLP scans",
				"body and MCP inspection", "reach only DefenseClaw", "egress_callout: ask your administrator to register the DefenseClaw callout again"},
			[]string{"ready for agents"}},
		{"none", strings.Replace(otherCalloutInfo, `"state":"other"`, `"state":"none"`, 1), 1,
			[]string{"fail  egress_callout", "no egress callout is registered"}, nil},
		{"open", strings.Replace(otherCalloutInfo, `"fail_mode":"closed"`, `"fail_mode":"open"`, 1), 1,
			[]string{"fail  egress_callout", "keep their egress allow list without these checks", "unattended runs reach only DefenseClaw"}, nil},
		{"ours", `{"sign_in":"oidc","egress_callout":{"state":"defenseclaw","fail_mode":"closed"}}`, 0,
			[]string{"ok    egress_callout", "the cluster components were not checked"}, []string{"protections are off"}},
		{"unknown", `{"sign_in":"oidc","egress_callout":{"state":"unknown","fail_mode":"closed"}}`, 0,
			[]string{"warn  egress_callout", "cannot verify the egress callout", "cannot tell which egress callout", "the cluster components were not checked"}, nil},
		{"older gateway", "", 0, []string{"skip  egress_callout", "the cluster components were not checked"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSubAdminFake(t)
			f.infoBody = tc.info
			c := f.context()
			subAdminSeams(t, func() (*substrateSession, error) { return f.session(t, c), nil }, nil)
			out, _, err := runSubAdmin(newSubstrateDoctorCmd())
			if got := cliusage.ExitCode(err); (err == nil) != (tc.exit == 0) || (err != nil && got != tc.exit) {
				t.Fatalf("exit %d (err %v), want %d\n%s", got, err, tc.exit, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(out, w) {
					t.Errorf("output has %q:\n%s", w, out)
				}
			}
		})
	}
}

// useFakeAdminWithInfo is useFakeAdmin with an /info answer (the route takes
// no token, which fakeAdmin refuses).
func useFakeAdminWithInfo(t *testing.T, f *fakeAdmin, info string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/substrate/info" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(info))
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	claims, _ := json.Marshal(map[string]any{"sub": "user-1", "email": "dev@example.test", "exp": time.Now().Add(time.Hour).Unix(), "iss": "https://sso.example.test", "aud": []string{"defenseclaw"}})
	jwt := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln"
	file := filepath.Join(t.TempDir(), "workload-token")
	if err := os.WriteFile(file, []byte(jwt), 0o600); err != nil {
		t.Fatal(err)
	}
	old := substrateOpen
	substrateOpen = func(*cobra.Command, *substrateCommon) (*substrateSession, error) {
		c := auth.Context{AdminURL: srv.URL, Profile: "eng"}
		src := auth.NewSource("test", c, nil, auth.SourceOptions{Workload: &auth.WorkloadOptions{TokenFile: file}})
		cl, err := api.New(api.Options{Base: srv.URL, Token: src.Token})
		if err != nil {
			return nil, err
		}
		return &substrateSession{Name: "test", Ctx: c, Source: src, Client: cl}, nil
	}
	t.Cleanup(func() { substrateOpen = old })
}

// GAP-0497 (J32 actors-with-other): status said nothing while another
// callout held the slot. Now status, of the account and of one agent, says
// which protections are off; with the DefenseClaw callout it says nothing.
func TestGAP0497StatusSaysWhichProtectionsAreOff(t *testing.T) {
	actors := map[string]any{"actors": []map[string]any{{"atespace": "dc-eng", "name": "l7awo-1", "uid": "u1", "profile": "eng",
		"connector": "claudecode", "created_at": time.Now().Add(-time.Minute), "state": "running"}}}
	for _, args := range [][]string{{}, {"l7awo-1"}} {
		useFakeAdminWithInfo(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){"GET actors": jsonReply(actors)}}, otherCalloutInfo)
		out, _, err := runSubstrate(t, newSubstrateStatusCmd(), args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"Egress:", "another egress callout is in place of DefenseClaw's", "ask hosts", "URL rules", "secret and DLP scans", "body and MCP inspection"} {
			if !strings.Contains(out, w) {
				t.Errorf("status %v lacks %q:\n%s", args, w, out)
			}
		}
		useFakeAdminWithInfo(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){"GET actors": jsonReply(actors)}},
			`{"sign_in":"oidc","egress_callout":{"state":"defenseclaw","fail_mode":"closed"}}`)
		if out, _, err = runSubstrate(t, newSubstrateStatusCmd(), args...); err != nil || strings.Contains(out, "Egress:") {
			t.Errorf("status %v with the DefenseClaw callout: %v\n%s", args, err, out)
		}
	}
	// --json carries the member.
	useFakeAdminWithInfo(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){"GET actors": jsonReply(actors)}}, otherCalloutInfo)
	out, _, err := runSubstrate(t, newSubstrateStatusCmd(), "--json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Egress *api.EgressCallout `json:"egress_callout"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || !doc.Egress.Replaced() || len(doc.Egress.ChecksOff) == 0 {
		t.Fatalf("status --json: %v\n%s", err, out)
	}
}

// --- consolidated from substrate_egress_launcher_gap0505_test.go ---

const ourCalloutInfo = `{"sign_in":"oidc","attach":true,"egress_callout":{"state":"defenseclaw","fail_mode":"closed"}}`

// gap0505Fake answers create with a new actor, list with it, and create
// failures for the batch case.
func gap0505Fake(createFails bool) *fakeAdmin {
	actor := api.Actor{Atespace: "dc-eng", Name: "j32cb-1", UID: "u1", Profile: "eng", Connector: "claudecode", State: "running"}
	return &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"POST actors": func(w http.ResponseWriter, r *http.Request) {
			if createFails {
				jsonStatus(http.StatusInternalServerError, "boom")(w, r)
				return
			}
			var req api.CreateRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			a := actor
			a.Name = req.Name
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(a)
		},
		"GET actors": jsonReply(map[string]any{"actors": []api.Actor{actor}}),
	}}
}

func gap0505Target(t *testing.T, s *substrateSession, f *substrateRunFlags) substrateRunTarget {
	t.Helper()
	t.Setenv("DEFENSECLAW_SUBSTRATE_PROFILE", "")
	t.Setenv("DEFENSECLAW_SUBSTRATE_TEMPLATE", "")
	target, err := resolveSubstrateRunTarget(s, f, "claude")
	if err != nil {
		t.Fatal(err)
	}
	return target
}

// GAP-0505 (J32 ours-then-other, closed mode): with another callout in
// Substrate's egress slot, run and run --task printed only "Started ..."
// and the agent's curl said "Could not resolve host"; the summary was built
// only for status and doctor. Now the create every run, run --task and
// --detach make prints status's Egress line after "Started", and nothing
// while the DefenseClaw callout holds the slot.
func TestGAP0505RunPrintsTheEgressLineAfterStarted(t *testing.T) {
	for _, tc := range []struct {
		name, info string
		batch      string
		want       bool
	}{
		{"other closed", otherCalloutInfo, "", true},
		{"none", strings.Replace(otherCalloutInfo, `"state":"other"`, `"state":"none"`, 1), "", true},
		{"ours", ourCalloutInfo, "", false},
		{"older gateway", `{"sign_in":"oidc","attach":true}`, "", false},
		// A batch prints it once for all its tasks (runSubstrateBatch).
		{"batch task", otherCalloutInfo, "b-1234", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useFakeAdminWithInfo(t, gap0505Fake(false), tc.info)
			s, err := substrateOpen(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			fl := &substrateRunFlags{}
			target := gap0505Target(t, s, fl)
			cmd := &cobra.Command{}
			var errOut strings.Builder
			cmd.SetOut(new(strings.Builder))
			cmd.SetErr(&errOut)
			if _, err := substrateCreate(t.Context(), cmd, s, target, fl, api.CreateRequest{Name: "j32cb", BatchID: tc.batch}, ""); err != nil {
				t.Fatal(err)
			}
			out := errOut.String()
			started, egress := strings.Index(out, "Started "), strings.Index(out, "Egress: ")
			if !tc.want {
				if egress >= 0 {
					t.Fatalf("printed the Egress line:\n%s", out)
				}
				return
			}
			if started < 0 || egress < started {
				t.Fatalf("no Egress line after Started:\n%s", out)
			}
			for _, w := range []string{"protections are off", "ask hosts", "reach only DefenseClaw", "every other host is refused"} {
				if !strings.Contains(out[egress:], w) {
					t.Errorf("Egress line lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

// GAP-0505: the Egress line is status's (one text, substrateEgressSummary),
// and a task's end prints it from the same /info read as the token refusal.
func TestGAP0505TaskEndLineIsStatusLine(t *testing.T) {
	var e api.EgressCallout
	if err := json.Unmarshal([]byte(`{"state":"other","fail_mode":"closed","checks_off":["ask hosts"]}`), &e); err != nil {
		t.Fatal(err)
	}
	if got, want := substrateEgressLine(&e), "Egress: "+substrateEgressSummary(&e); got != want {
		t.Fatalf("launcher line %q, want status's %q", got, want)
	}
	for _, quiet := range []*api.EgressCallout{nil, {State: "defenseclaw", FailMode: "closed"}, {State: "unknown", FailMode: "closed"}} {
		if got := substrateEgressLine(quiet); got != "" {
			t.Errorf("%+v printed %q", quiet, got)
		}
	}
	s := f12InfoClient(t, map[string]any{"sign_in": "oidc", "attach": true,
		"egress_callout": map[string]any{"state": "other", "fail_mode": "closed", "checks_off": []string{"ask hosts"}}})
	info := substrateTaskEndInfo(context.Background(), s)
	if info == nil || !strings.Contains(substrateEgressLine(info.EgressCallout), "reach only DefenseClaw") {
		t.Fatalf("task end info %+v", info)
	}
}

// GAP-0505: a batch shows none of its tasks' output, so it prints the Egress
// line itself, at its start and at its end.
func TestGAP0505BatchPrintsTheEgressLine(t *testing.T) {
	for _, tc := range []struct {
		name, info string
		want       int
	}{{"other", otherCalloutInfo, 2}, {"ours", ourCalloutInfo, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			useFakeAdminWithInfo(t, gap0505Fake(true), tc.info)
			s, err := substrateOpen(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "tasks.yaml")
			if err := os.WriteFile(file, []byte("- task: fix the tests\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fl := &substrateRunFlags{batch: file, noUpload: true}
			target := gap0505Target(t, s, fl)
			cmd := &cobra.Command{}
			var errOut bytes.Buffer
			cmd.SetOut(new(bytes.Buffer))
			cmd.SetErr(&errOut)
			_ = runSubstrateBatch(t.Context(), cmd, s, target, fl, "", nil, false)
			if got := strings.Count(errOut.String(), "Egress: another egress callout is in place of DefenseClaw's"); got != tc.want {
				t.Fatalf("%d Egress lines, want %d:\n%s", got, tc.want, errOut.String())
			}
		})
	}
}

// GAP-0505: connect prints the Egress line before it attaches.
func TestGAP0505ConnectPrintsTheEgressLine(t *testing.T) {
	for _, tc := range []struct {
		name, info string
		want       bool
	}{{"other", otherCalloutInfo, true}, {"ours", ourCalloutInfo, false}} {
		t.Run(tc.name, func(t *testing.T) {
			useFakeAdminWithInfo(t, gap0505Fake(false), tc.info)
			substrateNoConsole(t)
			cmd := newSubstrateConnectCmd()
			var out, errOut bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)
			cmd.SetArgs([]string{"j32cb-1", "--transport", "longpoll"})
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			// The fake has no relay: attach fails or runs until the deadline.
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			_ = cmd.ExecuteContext(ctx)
			if got := strings.Contains(errOut.String(), "Egress: another egress callout is in place of DefenseClaw's"); got != tc.want {
				t.Fatalf("Egress line printed %v, want %v:\n%s", got, tc.want, errOut.String())
			}
		})
	}
}

// --- consolidated from substrate_gap0250_test.go ---

// TestSubstrateChainEgressActionFromConfigGAP0250: the leader takes the
// chain egress action from config substrate.chain_egress_action, its one
// source (default block).
func TestSubstrateChainEgressActionFromConfigGAP0250(t *testing.T) {
	alert := &config.Config{Substrate: config.SubstrateConfig{ChainEgressAction: "Alert"}}
	for _, tc := range []struct {
		name         string
		cfg          *config.Config
		want, source string
	}{
		{"no config", nil, chainstate.EgressBlock, "default"},
		{"unset", &config.Config{}, chainstate.EgressBlock, "default"},
		{"config alert", alert, chainstate.EgressAlert, "config substrate.chain_egress_action"},
	} {
		if a, s := substrateChainEgressAction(tc.cfg); a != tc.want || s != tc.source {
			t.Errorf("%s: %q from %q, want %q from %q", tc.name, a, s, tc.want, tc.source)
		}
	}
}

// The serve command has no --chain-egress-action flag: the config key is the
// one source (GAP-0250; the flag never shipped).
func TestServeHasNoChainEgressActionFlagGAP0250(t *testing.T) {
	if f := serveCmd.Flags().Lookup("chain-egress-action"); f != nil {
		t.Fatalf("serve still registers --chain-egress-action (%s)", f.Usage)
	}
}

// --- consolidated from substrate_gap0474_test.go ---

// GAP-0474: the delete output says how many snapshots went with the agent.
func TestGAP0474DeleteOutputNamesThePurgedSnapshots(t *testing.T) {
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET actors": jsonReply(sampleActors()),
		"DELETE actors/eng-web/fix-tests-1": jsonReply(map[string]any{
			"atespace": "eng-web", "name": "fix-tests-1", "deleted": true, "snapshots": 3,
		}),
	}}
	useFakeAdmin(t, f)
	out, _, err := runSubstrate(t, newSubstrateDeleteCmd(), "fix-tests-1", "--yes")
	if err != nil || !strings.Contains(out, "Deleted eng-web/fix-tests-1: the agent, 3 snapshots and the checkpoints saved inside it") {
		t.Fatalf("delete = %q, %v", out, err)
	}
}
