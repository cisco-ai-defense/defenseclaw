// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/auth"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/workspace"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/substrate/relay"
	"github.com/spf13/cobra"
)

// --- consolidated from substrate_undo_gap0420_test.go ---

// gap0420Actor is the unattended --task agent the GAP-0420 tests share: one
// name and UID in one atespace, in the given state ("running" before a crash,
// "crashed" after it), so the record path and the UID check see one actor.
func gap0420Actor(state string) api.Actor {
	return api.Actor{Atespace: "eng-web", Name: "fix-tests-1", UID: "uid-1", State: state, Unattended: true}
}

func gap0420Bearer(context.Context) (string, error) { return "test-bearer", nil }

// gap0420Cluster is a TLS admin listener with one crashed --task agent:
// recover brings it back, its relay answers status with tasks (none after
// the crash) and records the task text posted to it.
type gap0420Cluster struct {
	mu     sync.Mutex
	posted []string
	tasks  map[string]any
}

func (c *gap0420Cluster) serve(t *testing.T) {
	const prefix = "/api/v1/substrate/actors/eng-web/fix-tests-1/"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/substrate/actors":
			_ = json.NewEncoder(w).Encode(map[string]any{"actors": []api.Actor{gap0420Actor("crashed")}})
		case r.Method == http.MethodPost && r.URL.Path == prefix+"recover":
			_ = json.NewEncoder(w).Encode(gap0420Actor("running"))
		case r.URL.Path == prefix+"attach/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "dcrelay/1", "tasks": c.tasks})
		case r.Method == http.MethodPost && r.URL.Path == prefix+"attach/task":
			var req relay.TaskRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			c.mu.Lock()
			c.posted = append(c.posted, req.Prompt)
			c.mu.Unlock()
			w.Header().Set("Content-Type", "application/x-ndjson")
			fmt.Fprintln(w, `{"type":"start","id":"t-2"}`)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
		default:
			http.Error(w, `{"error":"Not Found","reason":"not_found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "admin-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	old := substrateOpen
	substrateOpen = func(*cobra.Command, *substrateCommon) (*substrateSession, error) {
		ctx := auth.Context{AdminURL: srv.URL, AdminCAFile: caFile, Profile: "eng"}
		cl, err := api.New(api.Options{Base: srv.URL, HTTP: srv.Client(), Token: gap0420Bearer})
		if err != nil {
			return nil, err
		}
		return &substrateSession{Name: "test", Ctx: ctx, Client: cl, Bearer: gap0420Bearer}, nil
	}
	t.Cleanup(func() { substrateOpen = old })
}

// gap0420WriteRecord writes the record run --task keeps by hand, so the
// test also builds and runs at the parent, where nothing kept one.
func gap0420WriteRecord(t *testing.T) {
	t.Helper()
	rec := filepath.Join(auth.StateDir(), "substrate", "tasks", substrateCopyName(gap0420Actor("crashed"))+".json")
	if err := os.MkdirAll(filepath.Dir(rec), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rec, []byte(`{"version":1,"atespace":"eng-web","name":"fix-tests-1","uid":"uid-1","prompt":"append step 01 to step 30"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// GAP-0420: undo of a --task agent whose run was lost in a crash brings it
// back and starts the recorded task again (at least once). Before, the run
// never continued: undo refused (no folder record) and logs said "no
// headless task".
func TestGAP0420UndoStartsALostTaskAgain(t *testing.T) {
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	gap0420WriteRecord(t)
	c := &gap0420Cluster{tasks: map[string]any{}}
	c.serve(t)
	out, errOut, err := runSubstrate(t, newSubstrateUndoCmd(), "fix-tests-1", "--yes")
	if err != nil || len(c.posted) != 1 || c.posted[0] != "append step 01 to step 30" || !strings.Contains(out, "Started the task again") {
		t.Fatalf("undo of a crashed --task agent: err %v, posted %q\nout %s\nerr %s", err, c.posted, out, errOut)
	}
}

// GAP-0420: the task is started again only when it was lost: a relay that
// still knows the task (it finished, or it runs) gets no second copy, and a
// computer without the record (another computer) starts nothing.
func TestGAP0420UndoDoesNotStartAKnownOrForeignTaskAgain(t *testing.T) {
	t.Run("relay still has the task", func(t *testing.T) {
		t.Setenv("DEFENSECLAW_HOME", t.TempDir())
		gap0420WriteRecord(t)
		c := &gap0420Cluster{tasks: map[string]any{"t-1": map[string]any{"exit_code": 0}}}
		c.serve(t)
		_, _, _ = runSubstrate(t, newSubstrateUndoCmd(), "fix-tests-1", "--yes")
		if len(c.posted) != 0 {
			t.Fatalf("a task the relay still had was posted again: %q", c.posted)
		}
	})
	t.Run("no record on this computer", func(t *testing.T) {
		t.Setenv("DEFENSECLAW_HOME", t.TempDir())
		c := &gap0420Cluster{tasks: map[string]any{}}
		c.serve(t)
		_, _, _ = runSubstrate(t, newSubstrateUndoCmd(), "fix-tests-1", "--yes")
		if len(c.posted) != 0 {
			t.Fatalf("a computer without the record started a task: %q", c.posted)
		}
	})
}

// GAP-0420: status of a crashed --task agent on the computer that started
// it names undo as the way to start the task again.
func TestGAP0420StatusOfALostTaskNamesUndo(t *testing.T) {
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	gap0420WriteRecord(t)
	(&gap0420Cluster{tasks: map[string]any{}}).serve(t)
	out, _, err := runSubstrate(t, newSubstrateStatusCmd(), "fix-tests-1")
	if err != nil || !strings.Contains(out, "undo starts it again from the beginning") || !strings.Contains(out, "defenseclaw substrate undo fix-tests-1") {
		t.Fatalf("status of a lost task with its record: err %v\n%s", err, out)
	}
}

// --- consolidated from substrate_undo_gap0476_test.go ---

// GAP-0476: substrate undo reports the files it reverted, as path digests,
// with its checkpoint; when the report fails or the leader has no mark for
// the checkpoint, the undo stands and the launcher says what the chain may
// still report.
func TestGAP0476UndoReportsTheRevertedFiles(t *testing.T) {
	commit := strings.Repeat("cd", 20)
	info := &workspace.UndoInfo{ID: "2", Commit: commit, Removed: []string{"/work/app/dl.sh"}, Restored: []string{"/work/app/run.sh"}}
	removed, _ := guardrail.ToolChainPOSIXPathDigest("/work/app/dl.sh")
	restored, _ := guardrail.ToolChainPOSIXPathDigest("/work/app/run.sh")
	for _, tc := range []struct {
		name  string
		reply func(http.ResponseWriter, *http.Request)
		note  string
	}{
		{"known", jsonReply(map[string]any{"forgotten": 2, "checkpoint_known": true}), ""},
		{"unknown mark", jsonReply(map[string]any{"forgotten": 2, "checkpoint_known": false}), "has no mark for restore point 2"},
		{"older gateway", jsonStatus(http.StatusNotFound, "not_found"), "the cluster was not told about this undo"},
		{"older leader", jsonStatus(http.StatusBadGateway, "chain_report_failed"), "the cluster was not told about this undo"},
	} {
		var sent api.WorkspaceEvent
		reply := tc.reply
		f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
			"POST actors/eng-web/fix-tests-1/workspace-event": func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&sent)
				reply(w, r)
			},
		}}
		useFakeAdmin(t, f)
		s, err := substrateOpen(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetErr(&stderr)
		substrateReportUndo(context.Background(), cmd, s.Client, api.Actor{Atespace: "eng-web", Name: "fix-tests-1"}, info)
		if sent.Event != "undo" || sent.Checkpoint != commit || len(sent.Removed) != 1 || sent.Removed[0] != removed ||
			len(sent.Restored) != 1 || sent.Restored[0] != restored {
			t.Fatalf("%s: sent %+v", tc.name, sent)
		}
		if got := stderr.String(); (tc.note == "") != (got == "") || !strings.Contains(got, tc.note) {
			t.Fatalf("%s: note %q, want %q", tc.name, got, tc.note)
		}
	}
}

// --- consolidated from substrate_usd_gap1175_test.go ---

// TestGAP1175SubstrateUSDShowsSubCentCost: substrate-1 GAP-1175. A turn of
// the kit's default model costs a fraction of a cent; the COST column
// rounded it to $0.00, as if it had no cost.
func TestGAP1175SubstrateUSDShowsSubCentCost(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	for i, c := range []struct {
		in   *float64
		want string
	}{
		{nil, "-"},
		{f(0), "$0.00"},
		{f(0.0022), "$0.0022"},
		{f(0.00001), "<$0.0001"},
		{f(16.13), "$16.13"},
		{f(0.01), "$0.01"},
	} {
		if got := substrateUSD(c.in); got != c.want {
			t.Errorf("case %d: substrateUSD = %q, want %q", i, got, c.want)
		}
	}
}

// --- consolidated from substrate_workload_msgs_gap0541_test.go ---

// GAP-0541: a workload whose profile has no launcher atespace was told "you
// may not use that profile ... leave --profile out" although it named no
// profile. The cluster now says profile_no_atespace and the launcher names
// the profile and the fix.
func TestGAP0541ProfileWithNoLauncherAtespaceNamesTheFix(t *testing.T) {
	msg := substrateAPIMessage(&api.Error{Status: 403, Reason: "profile_no_atespace", Detail: "ci-profile"})
	if !strings.Contains(msg, "your profile ci-profile has no launcher atespace") || !strings.Contains(msg, "substrate.launcher_atespaces") ||
		strings.Contains(msg, "leave --profile out") {
		t.Fatalf("message = %q", msg)
	}
}

// GAP-0543: a token whose subject or claims the cluster does not allow was
// told to sign in again, which repeats the same refusal. It now says the
// identity is not allowed; an expired or bad token still says sign in.
func TestGAP0543IdentityRefusalDoesNotSaySignInAgain(t *testing.T) {
	for _, reason := range []string{"subject", "claims"} {
		msg := substrateAPIMessage(&api.Error{Status: 401, Reason: reason})
		if strings.Contains(msg, "Sign in again with") || !strings.Contains(msg, "does not allow this identity") {
			t.Errorf("%s: %q", reason, msg)
		}
	}
	if msg := substrateAPIMessage(&api.Error{Status: 401, Reason: "expired"}); !strings.Contains(msg, "Sign in again with") {
		t.Errorf("expired: %q", msg)
	}
}

// --- consolidated from windows_enterprise_enrollment_gap1893_test.go ---

// GAP-1893: status listed an account skipped for a per-user DefenseClaw
// install (GAP-1733) as failed for every connector, while the totals said
// failed=0 and verify passed. Its connectors read skipped and its reason says
// skipped; once the per-user install is gone the rows read failed again until
// the guardian's next pass.
func TestGAP1893StatusShowsAPerUserInstallSkipAsSkipped(t *testing.T) {
	const alice, bob = "S-1-5-21-111-222-333-1001", "S-1-5-21-111-222-333-1002"
	previous := enterpriseHookPerUserInstallFolder
	t.Cleanup(func() { enterpriseHookPerUserInstallFolder = previous })
	perUser := true
	enterpriseHookPerUserInstallFolder = func(home, sid string) bool { return perUser && sid == bob }
	rows := []enterpriseHookReconcileRow{
		{User: "alice", SID: alice, UserHome: `C:\Users\alice`, Connector: "claudecode", OK: true},
		{User: "bob", SID: bob, UserHome: `C:\Users\bob`, Connector: "claudecode", Error: enterpriseHookAccountPerUserInstallFailure},
		{User: "bob", SID: bob, UserHome: `C:\Users\bob`, Connector: "copilot", Error: enterpriseHookAccountPerUserInstallFailure},
	}
	find := func() (string, map[string]string) {
		for _, account := range windowsEnterpriseEnrollmentAccounts(rows) {
			if account.SID == bob {
				return account.Reason, account.Connectors
			}
		}
		t.Fatal("bob is not listed")
		return "", nil
	}
	reason, states := find()
	if states["claudecode"] != "skipped" || states["copilot"] != "skipped" {
		t.Fatalf("states = %v, want skipped for both connectors", states)
	}
	if strings.Contains(reason, "failed") || !strings.HasPrefix(reason, "skipped: claudecode: ") ||
		!strings.Contains(reason, "per-user DefenseClaw install") {
		t.Fatalf("reason = %q, want the skip reason and no failure", reason)
	}
	perUser = false
	reason, states = find()
	if states["claudecode"] != "failed" || !strings.HasPrefix(reason, "failed: claudecode: ") {
		t.Fatalf("after the per-user install is removed: states = %v reason = %q, want failed", states, reason)
	}
}
