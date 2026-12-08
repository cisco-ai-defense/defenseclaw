// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/auth"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/workspace"
	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxcli"
	"github.com/defenseclaw/defenseclaw/internal/substrate/asks"
	"github.com/defenseclaw/defenseclaw/internal/substrate/bundle"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
	"github.com/defenseclaw/defenseclaw/internal/substrate/identity"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
	"github.com/spf13/cobra"
)

// --- consolidated from substrate_gap0531_test.go ---

// GAP-0531 / GAP-0494 wiring: the pod's bundle store (admin listener and
// controller inbox, both built by newSubstrateBundleStore) decides the
// stage atespaces from the live config it is given, not the boot config.
func TestGAP0531BundleStoreIsWiredToTheLiveConfig(t *testing.T) {
	boot := &config.Config{}
	boot.Substrate.LauncherAtespaces = map[string][]string{"eng": {"dc-eng"}}
	live := *boot
	live.Substrate.LauncherAtespaces = map[string][]string{"eng": {"dc-eng"}, "ops": {"dc-ops"}}
	s := newSubstrateBundleStore(bundle.NewMemoryConfigMaps(), boot, func() *config.Config { return &live })
	if s.Live == nil || s.Live() != &live || s.Base != boot {
		t.Fatalf("store wiring: Live set %v, Base is boot %v", s.Live != nil, s.Base == boot)
	}
}

// GAP-0531: --allow-flagged without --apply is refused before anything is
// read (it was accepted silently on an empty pull).
func TestGAP0531AllowFlaggedNeedsApply(t *testing.T) {
	_, _, err := runSubstrate(t, newSubstratePullCmd(), "a1", "--allow-flagged")
	if cliusage.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--allow-flagged goes with --apply") {
		t.Fatalf("err = %v (exit %d)", err, cliusage.ExitCode(err))
	}
}

// substrate-1 GAP-0489 (RV-T6A): pull's --exclude and --no-exclude say
// opposite things, refused before anything is read.
func TestGAP0489PullExcludeAndNoExcludeConflict(t *testing.T) {
	_, _, err := runSubstrate(t, newSubstratePullCmd(), "a1", "--exclude", "config/local.yaml", "--no-exclude")
	if cliusage.ExitCode(err) != 2 || !strings.Contains(err.Error(), "--no-exclude") {
		t.Fatalf("pull --exclude --no-exclude: %v (exit %d)", err, cliusage.ExitCode(err))
	}
}

// --- consolidated from substrate_gap0601_test.go ---

// GAP-0601: the leader runs its chain state with the start grace that
// covers a gateway's note of a step it could not record during an outage.
func TestLeaderChainStartGraceGAP0601(t *testing.T) {
	opts, _ := leaderChainOptions(&config.Config{}, nil, t.TempDir(), time.Hour)
	if opts.StartGrace != leaderChainStartGrace || leaderChainStartGrace < 7*time.Second {
		t.Fatalf("leader chain start grace %s (const %s), want at least one note retry (5 s) plus its timeout (2 s)",
			opts.StartGrace, leaderChainStartGrace)
	}
}

// --- consolidated from substrate_gap0642_test.go ---

// GAP-0642: after a rollout restart, the first `run --clone` failed with
// the network guard's 503. The new leader answered the clone's egress check
// unavailable for its whole start grace, also for an actor created after
// the restart. The leader as it is wired here (its registrations) answers
// that actor at once. An actor registered before the term, and a fork,
// still wait out the grace (GAP-0601).
func TestGAP0642LeaderAnswersAnActorRegisteredInItsTerm(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	person := registry.Person{Kind: "oidc", Issuer: "https://idp.example", Subject: "s-1", Principal: "eng1"}
	reg := func(name, uid, parent string) registry.Registration {
		return registry.Registration{Atespace: "dc-eng", UID: uid, Name: name, Connector: "claudecode", Person: person, ParentUID: parent}
	}
	request := func(name, uid string) chainstate.EgressRequest {
		return chainstate.EgressRequest{Actor: chainstate.Actor{Atespace: "dc-eng", UID: uid}, Name: name, Host: "github.com", Method: "GET"}
	}
	// "older" is on disk when the leader process starts: not registered in its term.
	before, err := registry.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Its CreatedAt was written by another node whose clock is an hour ahead
	// of this one: compared with the term's start it would look born in the
	// term (GAP-1148). The leader's own set does not read it.
	skewed := reg("old-1", "7a2b3c4d-5e6f-4a70-8b9c-0d1e2f3a4b5c", "")
	skewed.CreatedAt = time.Now().Add(time.Hour)
	if err := before.Put(ctx, skewed); err != nil {
		t.Fatal(err)
	}
	store, err := registry.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	opts, _ := leaderChainOptions(&config.Config{}, store, t.TempDir(), time.Hour)
	svc, err := chainstate.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	svc.Leading()
	put := func(name, uid, parent string) chainstate.EgressRequest {
		t.Helper()
		if err := store.Put(ctx, reg(name, uid, parent)); err != nil {
			t.Fatalf("put %s: %v", name, err)
		}
		return request(name, uid)
	}
	fresh := put("sv17-c1", "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b", "")
	older := request("old-1", "7a2b3c4d-5e6f-4a70-8b9c-0d1e2f3a4b5c")
	fork := put("fork-1", "8b3c4d5e-6f7a-4b80-9c0d-1e2f3a4b5c6d", older.Actor.UID)
	if v, err := svc.Egress(ctx, fresh); err != nil || v.Deny {
		t.Fatalf("the first clone of an actor registered after the restart: %+v %v, want a clear answer", v, err)
	}
	for name, req := range map[string]chainstate.EgressRequest{"an actor registered before the term": older, "a fork": fork} {
		if v, err := svc.Egress(ctx, req); err == nil && !v.Deny {
			t.Errorf("%s was answered inside the start grace: %+v", name, v)
		}
	}
}

// --- consolidated from substrate_gap0720_test.go ---

// GAP-0720: the egress guard answers a CONNECT to a host the agent's rules
// do not allow with 403, which git reports like a refused token. run
// --clone must say the network rules refused the host (the reason code and
// its fix), not offer a token that cannot help, and add no secret.
func TestGAP0720CloneRefusedByRulesIsNotACredential(t *testing.T) {
	const repo = "https://git.corp.example/team/app.git"
	cases := []struct {
		name, policy string
		allowed      bool
		wantRules    bool
	}{
		{"refused", "in force", false, true},
		{"no policy", "none", false, true},
		{"allowed keeps the token offer", "in force", true, false},
		{"unknown keeps the token offer", "unknown", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			posts := 0
			useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
				"GET secret-templates": func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(b1CloneTemplates))
				},
				"GET secrets": jsonReply(map[string]any{"secrets": []any{}}),
				"POST secrets": func(w http.ResponseWriter, _ *http.Request) {
					mu.Lock()
					posts++
					mu.Unlock()
					w.WriteHeader(http.StatusInternalServerError)
				},
				"GET policy/explain": func(w http.ResponseWriter, r *http.Request) {
					jsonReply(map[string]any{"egress": map[string]any{"policy": tc.policy},
						"host": map[string]any{"host": r.URL.Query().Get("host"), "allowed": tc.allowed}})(w, r)
				},
			}})
			cmd, cl, errb := b1CloneSetup(t, false, true)
			calls := 0
			_, err := substrateCloneOnce(t.Context(), cmd, cl, api.Actor{Atespace: "eng", Name: "a1"}, &substrateRunFlags{clone: repo},
				func() (*workspace.CloneResult, error) {
					calls++
					return nil, &workspace.CloneError{URL: repo, Exit: 128,
						Message: "unable to access '" + repo + "/': CONNECT tunnel failed, response 403"}
				})
			if err == nil || calls != 1 || posts != 0 {
				t.Fatalf("err %v calls=%d posts=%d stderr %q", err, calls, posts, errb.String())
			}
			msg := err.Error()
			rules := strings.Contains(msg, "not_in_allow_only") && strings.Contains(msg, "do not allow git.corp.example")
			if rules != tc.wantRules {
				t.Fatalf("rules message = %v, want %v: %s", rules, tc.wantRules, msg)
			}
			if token := strings.Contains(msg, "needs a token"); token == tc.wantRules {
				t.Fatalf("token offer = %v, want %v: %s", token, !tc.wantRules, msg)
			}
		})
	}
}

// An LFS object host the rules do not allow is named, even when the git
// host itself is allowed.
func TestGAP0720CloneRefusedObjectHost(t *testing.T) {
	const repo = "https://git.corp.example/team/app.git"
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET policy/explain": func(w http.ResponseWriter, r *http.Request) {
			h := r.URL.Query().Get("host")
			jsonReply(map[string]any{"egress": map[string]any{"policy": "in force"},
				"host": map[string]any{"host": h, "allowed": h == "git.corp.example"}})(w, r)
		},
	}})
	cmd, cl, _ := b1CloneSetup(t, false, true)
	_, err := substrateCloneOnce(t.Context(), cmd, cl, api.Actor{Atespace: "eng", Name: "a1"}, &substrateRunFlags{clone: repo},
		func() (*workspace.CloneResult, error) {
			return nil, &workspace.CloneError{URL: repo, Exit: 128,
				Message: "Smudge error: Error downloading lib.bin (abc): batch response: Get \"https://media.example-cdn.test/o/abc\": CONNECT tunnel failed, response 403"}
		})
	if err == nil || !strings.Contains(err.Error(), "do not allow media.example-cdn.test") {
		t.Fatalf("err %v", err)
	}
}

// --- consolidated from substrate_gap1181_test.go ---

// TestGAP1181ApprovalsSecretBindingRun: a person's ask to bind their own
// secret has no agent run, so the RUN column says "secret binding", not
// "attached"; an agent's ask still says attached.
func TestGAP1181ApprovalsSecretBindingRun(t *testing.T) {
	now := time.Now()
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET asks": jsonReply(map[string]any{"asks": []map[string]any{
			{"id": "b1", "kind": "secret_binding", "summary": "alice@example.com asks to bind their own secret hme-b (template github) to gitlab.com",
				"severity": "MEDIUM", "created": now.Add(-time.Minute)},
			{"id": "a1", "actor": "eng-web/alice-1", "summary": "reach example.com", "severity": "MEDIUM", "created": now.Add(-time.Minute)},
		}}),
	}})
	out, _, err := runSubstrate(t, newSubstrateApprovalsCmd(), "--all")
	if err != nil {
		t.Fatalf("approvals: %v", err)
	}
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "b1 ") && !strings.HasSuffix(strings.TrimSpace(line), "secret binding"):
			t.Errorf("binding ask row %q: want RUN secret binding", line)
		case strings.HasPrefix(line, "a1 ") && !strings.HasSuffix(strings.TrimSpace(line), "attached"):
			t.Errorf("agent ask row %q: want RUN attached", line)
		}
	}
	if !strings.Contains(out, "b1 ") || !strings.Contains(out, "a1 ") {
		t.Fatalf("approvals = %q", out)
	}
}

// --- consolidated from substrate_kit_refused_gap1177_test.go ---

// TestGAP1177KitRefusedShownAndMigrateSaysWhatToDo: substrate-1 GAP-1177.
// list, status and doctor showed a kit-refused actor (no network) as plain
// running, and migrate answered "the cluster has no such item, or it is not
// yours" for an agent list had just found.
func TestGAP1177KitRefusedShownAndMigrateSaysWhatToDo(t *testing.T) {
	actors := map[string]any{"actors": []map[string]any{
		{"atespace": "dc-eng", "name": "hmsm", "uid": "u1", "profile": "eng", "connector": "claudecode", "state": "running",
			"kit_refused": map[string]any{"kit": "1.0.9", "cluster": "1.0.11", "fix": "rebuild the template with the current kit (defenseclaw substrate template build) and start a new agent from it"}},
		{"atespace": "dc-eng", "name": "fine", "uid": "u2", "profile": "eng", "connector": "claudecode", "state": "running"},
	}}
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET actors":                      jsonReply(actors),
		"POST actors/dc-eng/hmsm/migrate": jsonStatus(http.StatusNotFound, "not_found"),
	}}
	useFakeAdmin(t, f)
	out, _, err := runSubstrate(t, newSubstrateListCmd())
	if err != nil || !strings.Contains(out, "running, kit_refused") {
		t.Fatalf("list = %q, %v", out, err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "dc-eng/fine") && strings.Contains(line, "kit_refused") {
			t.Errorf("an accepted agent is marked: %q", line)
		}
	}
	_, _, err = runSubstrate(t, newSubstrateMigrateCmd(), "hmsm")
	if err == nil || strings.Contains(err.Error(), "no such item") || !strings.Contains(err.Error(), "template build") ||
		cliusage.ExitCode(err) != substrateExitRefused {
		t.Fatalf("migrate on a cluster without migrate = %v (exit %d)", err, cliusage.ExitCode(err))
	}
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := doctorKitRefused(context.Background(), s)
	if !ok || c.ID != "kit_refused" || c.Status != doctorWarn || !strings.Contains(c.Summary, "dc-eng/hmsm (kit 1.0.9)") || strings.Contains(c.Summary, "fine") {
		t.Fatalf("doctor kit_refused = %+v %v", c, ok)
	}
}

// --- consolidated from substrate_list_owner_gap0419_test.go ---

// GAP-0419: list --all's OWNER column tells an agent made outside the
// launcher from a person's.
func TestSubstrateListOwnerColumnGAP0419(t *testing.T) {
	for _, tc := range []struct {
		a    api.Actor
		want string
	}{
		{api.Actor{Owner: "eng1@example.com", Attribution: "person"}, "eng1@example.com"},
		{api.Actor{Attribution: "atespace", Foreign: true}, "not launcher (atespace only)"},
		{api.Actor{Foreign: true}, "not launcher (atespace only)"},
		{api.Actor{}, "-"},
	} {
		if got := substrateListOwner(tc.a); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.a, got, tc.want)
		}
	}
}

// --- consolidated from substrate_login_gap0421_test.go ---

// GAP-0421: login keeps a CA file given as a relative path as an absolute
// one, so a later command from another folder still reads it.
func TestSubstrateLoginStoresAbsoluteCAPathsGAP0421(t *testing.T) {
	home, work, elsewhere := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", home)
	for _, name := range []string{"lab-ca.pem", "sso-ca.pem"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	enc := base64.RawURLEncoding.EncodeToString
	claims, _ := json.Marshal(map[string]any{"iss": "https://ci.example.test", "sub": "repo:x", "aud": "defenseclaw", "exp": time.Now().Add(time.Hour).Unix()})
	tok := filepath.Join(work, "ci-token")
	if err := os.WriteFile(tok, []byte(enc([]byte(`{"alg":"RS256"}`))+"."+enc(claims)+".c2ln"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	if _, _, err := runSubstrate(t, newSubstrateLoginCmd(), "--name", "lab", "--admin-url", "https://127.0.0.1:1",
		"--admin-ca-file", "lab-ca.pem", "--issuer-ca-file", "./sso-ca.pem", "--workload", "--workload-token-file", tok); err != nil {
		t.Fatalf("login: %v", err)
	}
	t.Chdir(elsewhere)
	cf, err := auth.LoadContexts()
	if err != nil {
		t.Fatal(err)
	}
	c := cf.Contexts["lab"]
	for flag, got := range map[string]string{"admin-ca-file": c.AdminCAFile, "issuer-ca-file": c.IssuerCAFile} {
		if !filepath.IsAbs(got) {
			t.Errorf("--%s saved as %q, not an absolute path", flag, got)
			continue
		}
		if _, err := os.Stat(got); err != nil {
			t.Errorf("--%s saved as %q, unreadable from another folder: %v", flag, got, err)
		}
	}
}

// --- consolidated from substrate_login_workload_gap0542_test.go ---

// GAP-0542: login --workload warns when the cluster says no
// match.substrate.workloads entry matches the workload's subject; a match,
// and an older cluster that sends no workload answer, give no warning. The
// subject is printed as one safe line.
func TestGAP0542LoginWorkloadWarnsWhenNoEntryMatches(t *testing.T) {
	answers := map[string]string{
		"/none":  `{"actors":[],"workload":{"subject":"repo:acme@1/web@2:ref:refs/heads/main","entry":"","profile":""}}`,
		"/match": `{"actors":[],"workload":{"subject":"repo:acme@1/web@2:ref:refs/heads/main","entry":"repo:acme@1/web@2:*","profile":"ci"}}`,
		"/old":   `{"actors":[]}`,
		"/esc":   `{"actors":[],"workload":{"subject":"repo:x\u001b[2J\nfake line","entry":""}}`,
	}
	cur := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/substrate/actors" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answers[cur]))
	}))
	defer srv.Close()
	warning := func(base, tokenSubject string) string {
		t.Helper()
		cur = base
		cl, err := api.New(api.Options{Base: srv.URL, Token: func(context.Context) (string, error) { return "t", nil }})
		if err != nil {
			t.Fatal(err)
		}
		_, wm, err := cl.ListWithWorkload(context.Background(), api.ListOptions{})
		if err != nil {
			t.Fatalf("%s: %v", base, err)
		}
		return substrateWorkloadWarning(wm, tokenSubject)
	}
	if got := warning("/none", "from-token"); got != "no match.substrate.workloads entry matches repo:acme@1/web@2:ref:refs/heads/main; it gets the default profile" {
		t.Errorf("no match: %q", got)
	}
	if got := warning("/match", "from-token"); got != "" {
		t.Errorf("match: %q", got)
	}
	if got := warning("/old", "from-token"); got != "" {
		t.Errorf("older cluster: %q", got)
	}
	if got := warning("/esc", "from-token"); strings.ContainsAny(got, "\x1b\n") || !strings.Contains(got, "fake line") {
		t.Errorf("unsafe subject printed: %q", got)
	}
	// No subject from the cluster: the token's is named.
	if got := substrateWorkloadWarning(&api.WorkloadMatch{}, "repo:acme/web:ref:refs/heads/main"); !strings.Contains(got, "matches repo:acme/web:ref:refs/heads/main;") {
		t.Errorf("token subject: %q", got)
	}
}

// --- consolidated from substrate_logout_gap0409_test.go ---

// GAP-0409: a gateway that can't end sign-ins (before 1.0.11, or with
// ending sign-ins off) answers 404, and logout says how long a copied
// token still works instead of implying it ended it.
func TestSubstrateLogoutNoteGAP0409(t *testing.T) {
	now := time.Date(2026, 11, 17, 16, 0, 0, 0, time.UTC)
	note := substrateLogoutNote(&auth.Token{AccessToken: "acc-marker", IDToken: "id-marker", Expiry: now.Add(282 * time.Second)}, now)
	for _, want := range []string{"works until 16:04 UTC", "about 5 min", "can't end sign-ins"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q has no %q", note, want)
		}
	}
	if strings.Contains(note, "marker") {
		t.Fatalf("the note shows a token: %q", note)
	}
	for name, tok := range map[string]*auth.Token{
		"nothing stored": nil,
		"expired":        {AccessToken: "a", Expiry: now.Add(-time.Second)},
		"no token":       {Expiry: now.Add(time.Hour)},
	} {
		if got := substrateLogoutNote(tok, now); got != "" {
			t.Errorf("%s: note %q, want none", name, got)
		}
	}
	if got := substrateLogoutNote(&auth.Token{AccessToken: "a", Expiry: now.Add(10 * time.Second)}, now); !strings.Contains(got, "about 1 min") {
		t.Errorf("short remainder: %q", got)
	}
}

// With the 15-minute sign-in age limit, a copied token works until the
// earlier of its exp and iat + 15 minutes, and the note says so.
func TestSubstrateLogoutNoteSignInAgeGAP0409(t *testing.T) {
	now := time.Date(2026, 11, 17, 16, 0, 0, 0, time.UTC)
	jwt := func(iat time.Time) string {
		enc := base64.RawURLEncoding.EncodeToString
		body := fmt.Sprintf(`{"iat":%d,"exp":%d}`, iat.Unix(), now.Add(time.Hour).Unix())
		return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(body)) + ".sig"
	}
	// Issued 5 minutes ago with exp an hour ahead: works for 10 more minutes.
	tok := &auth.Token{AccessToken: jwt(now.Add(-5 * time.Minute)), IDToken: jwt(now.Add(-6 * time.Minute)), Expiry: now.Add(time.Hour)}
	note := substrateLogoutNote(tok, now)
	for _, want := range []string{"works until 16:10 UTC", "about 10 min", "at most 15 minutes", "can't end sign-ins"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q has no %q", note, want)
		}
	}
	// Issued 20 minutes ago: the cluster already refuses it, no note.
	old := jwt(now.Add(-20 * time.Minute))
	if got := substrateLogoutNote(&auth.Token{AccessToken: old, IDToken: old, Expiry: now.Add(time.Hour)}, now); got != "" {
		t.Errorf("20-minute-old sign-in: note %q, want none", got)
	}
}

// --- consolidated from substrate_logs_gap0406_test.go ---

// GAP-0406: `logs NAME` of a finished headless task printed nothing and
// exited 0 when the agent took longer than 3 s to answer (a woken or busy
// actor, a loaded cluster): the snapshot window counted the wait for the
// attach route, so the read was cancelled before the log arrived.
func TestGAP0406LogsOfAFinishedTaskWaitsForASlowAgent(t *testing.T) {
	const prefix = "/api/v1/substrate/actors/eng-web/fix-tests-1/attach/"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, `{"error":"Unauthorized","reason":"missing"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/substrate/actors":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sampleActors())
		case r.URL.Path == prefix+"status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"tasks": map[string]any{
				"t-1": map[string]any{"started": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), "exit_code": 0}}})
		case r.URL.Path == prefix+"task/t-1":
			// The agent answers late: the actor was woken for the read.
			time.Sleep(4500 * time.Millisecond)
			w.Header().Set("Content-Type", "application/x-ndjson")
			for _, line := range []string{`{"type":"start","id":"t-1"}`, `{"type":"stdout","data":"ok"}`, `{"type":"exit","code":0}`} {
				fmt.Fprintln(w, line)
			}
		default:
			http.Error(w, `{"error":"Not Found","reason":"not_found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "admin-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	claims, _ := json.Marshal(map[string]any{"sub": "user-1", "email": "dev@example.test", "exp": time.Now().Add(time.Hour).Unix(), "iss": "https://sso.example.test", "aud": []string{"defenseclaw"}})
	tokFile := filepath.Join(t.TempDir(), "workload-token")
	if err := os.WriteFile(tokFile, []byte("e30."+base64.RawURLEncoding.EncodeToString(claims)+".c2ln"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := substrateOpen
	substrateOpen = func(*cobra.Command, *substrateCommon) (*substrateSession, error) {
		c := auth.Context{AdminURL: srv.URL, AdminCAFile: caFile, Profile: "eng"}
		src := auth.NewSource("test", c, nil, auth.SourceOptions{Workload: &auth.WorkloadOptions{TokenFile: tokFile}})
		cl, err := api.New(api.Options{Base: srv.URL, Token: src.Token, HTTP: srv.Client()})
		if err != nil {
			return nil, err
		}
		return &substrateSession{Name: "test", Ctx: c, Source: src, Bearer: src.Token, Client: cl}, nil
	}
	t.Cleanup(func() { substrateOpen = old })
	out, errOut, err := runSubstrate(t, newSubstrateLogsCmd(), "fix-tests-1")
	if err != nil {
		t.Fatalf("logs: %v (stderr %q)", err, errOut)
	}
	if !strings.Contains(out, "ok") {
		t.Fatalf("logs of a finished task printed %q (stderr %q): the output is lost", out, errOut)
	}
}

// --- consolidated from substrate_policy_explain_gap0653_test.go ---

// GAP-0653: policy explain took only an agent name, so a person could not
// ask what profile they get. With no name it asks for the person's own
// answer (no actor in the query) and prints the default profile and the
// assignments that did not select them.
func TestSubstratePolicyExplainWithNoNameAsksForThePersonsProfileGAP0653(t *testing.T) {
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET policy/explain": jsonReply(map[string]any{
			"profile": "eng", "default_profile": "eng", "profile_source": "default_profile",
			"unmatched_assignments": []any{map[string]any{"assignment": 1, "did_not_select_you": []any{"groups"}}},
		}),
	}}
	useFakeAdmin(t, f)
	out, _, err := runSubstrate(t, newSubstratePolicyExplainCmd())
	if err != nil {
		t.Fatalf("policy explain with no name: %v", err)
	}
	for _, want := range []string{"default_profile: eng", "profile_source: default_profile", "groups"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	if last := f.calls[len(f.calls)-1]; strings.Contains(last, "actor=") {
		t.Errorf("a no-name explain named an actor: %s", last)
	}
	if _, _, err := runSubstrate(t, newSubstratePolicyExplainCmd(), "a", "b"); err == nil {
		t.Error("two names must be refused")
	}
}

// --- consolidated from substrate_pull_elsewhere_gap0489_test.go ---

// GAP-0489: on a computer without the record, pull takes the checkout it
// runs in as the baseline (workspace TestPullOnAnotherComputerUsesTheCheckoutGAP0489).
// When it cannot (not a checkout, no agent folder of that name) the refusal
// is exit 3 and says why and what works; the help says where pull works.
func TestSubstratePullOnAnotherComputerSaysWhatWorksGAP0489(t *testing.T) {
	a := api.Actor{Atespace: "eng-web", Name: "fix-tests-1"}
	err := substratePullElsewhere(a, &workspace.NoRecordError{Reason: "this folder is not a git checkout with a commit to compare the agent's work with"})
	if cliusage.ExitCode(err) != substrateExitRefused {
		t.Fatalf("exit %d, want %d: %v", cliusage.ExitCode(err), substrateExitRefused, err)
	}
	for _, want := range []string{a.Atespace + "/" + a.Name + ": this computer has no record of the folder you sent", "not a git checkout",
		"Run pull in a git checkout of the folder you sent", "defenseclaw substrate connect " + a.Name, "git push it from inside the agent", "--push-branch works only on the computer you ran \"defenseclaw substrate run\" on"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal lacks %q: %v", want, err)
		}
	}
	// GAP-1111: push-branch pushes only to the origin the run computer
	// recorded, so the refusal shown elsewhere never offers it here.
	if strings.Contains(err.Error(), "pull "+a.Name+" --push-branch") {
		t.Errorf("refusal offers --push-branch on a computer where it exits 3: %v", err)
	}
	if long := newSubstratePullCmd().Long; !strings.Contains(long, "run it in a git checkout of that folder") {
		t.Errorf("pull help does not say where pull works:\n%s", long)
	}
}

// --- consolidated from substrate_pull_gap0472_test.go ---

// GAP-0472: pull --apply --yes wrote every flagged file. --yes takes the
// safe answer (no) and never accepts flagged files for the user; only
// --allow-flagged or a terminal answer of y does.
func TestGAP0472PullApplyYesDoesNotAcceptFlaggedFiles(t *testing.T) {
	asked := 0
	ask := func(answer bool) func() (bool, error) {
		return func() (bool, error) { asked++; return answer, nil }
	}
	cases := []struct {
		name                        string
		f                           substratePullFlags
		sensitive, tty, answer      bool
		wantAccept, wantWrite, asks bool
	}{
		{name: "--apply --yes, flagged, terminal", f: substratePullFlags{apply: true, yes: true}, sensitive: true, tty: true, wantAccept: false, wantWrite: true},
		{name: "--apply --yes, flagged, no terminal", f: substratePullFlags{apply: true, yes: true}, sensitive: true, wantAccept: false, wantWrite: true},
		{name: "--apply, flagged, no terminal", f: substratePullFlags{apply: true}, sensitive: true, wantAccept: false, wantWrite: true},
		{name: "--apply, flagged, answered no", f: substratePullFlags{apply: true}, sensitive: true, tty: true, answer: false, wantAccept: false, wantWrite: false, asks: true},
		{name: "--apply, flagged, answered yes", f: substratePullFlags{apply: true}, sensitive: true, tty: true, answer: true, wantAccept: true, wantWrite: true, asks: true},
		{name: "--apply --allow-flagged", f: substratePullFlags{apply: true, allowFlagged: true, yes: true}, sensitive: true, tty: true, wantAccept: true, wantWrite: true},
		{name: "--apply --yes, nothing flagged", f: substratePullFlags{apply: true, yes: true}, tty: true, wantAccept: false, wantWrite: true},
	}
	for _, tc := range cases {
		asked = 0
		accept, write, err := substratePullAccept(&tc.f, tc.sensitive, tc.tty, ask(tc.answer))
		if err != nil || accept != tc.wantAccept || write != tc.wantWrite || (asked == 1) != tc.asks {
			t.Errorf("%s: accept %v write %v asked %d err %v; want accept %v write %v asks %v", tc.name, accept, write, asked, err, tc.wantAccept, tc.wantWrite, tc.asks)
		}
	}
	if _, _, err := substratePullAccept(&substratePullFlags{apply: true}, true, true, func() (bool, error) { return false, errors.New("eof") }); err == nil {
		t.Error("a failed question was taken as an answer")
	}
}

// --- consolidated from substrate_resume_busy_gap0468_test.go ---

// GAP-0468: a busy node is told apart from a broken cluster.
func TestResumeBusySaysTheClusterIsBusyGAP0468(t *testing.T) {
	busy := substrateAPIMessage(&api.Error{Status: 503, Reason: "resume_busy"})
	if !strings.Contains(busy, "busy starting other agents") || !strings.Contains(busy, "--parallel") {
		t.Errorf("resume_busy: %q", busy)
	}
	if broken := substrateAPIMessage(&api.Error{Status: 502, Reason: "resume_failed"}); strings.Contains(broken, "busy") {
		t.Errorf("resume_failed reads as busy: %q", broken)
	}
}

// --- consolidated from substrate_run_agents_gap0722_test.go ---

// GAP-0722: run with no agent name used to list 7 of the supported agents
// from a hand-written sentence. The list now comes from the harness table,
// so a connector added there is named without a second edit.
func TestSubstrateRunNoAgentNamesEveryHarness(t *testing.T) {
	cmd := newSubstrateRunCmd()
	err := cmd.Args(cmd, nil)
	if err == nil {
		t.Fatal("run with no agent name must be refused")
	}
	msg := err.Error()
	names := harness.Names()
	if len(names) == 0 {
		t.Fatal("harness table is empty")
	}
	for _, n := range names {
		spec, _ := harness.Get(n)
		arg := sandboxcli.HarnessArg(spec)
		if !strings.Contains(msg, arg) {
			t.Errorf("no-agent message %q does not name %q (%s)", msg, arg, n)
		}
	}
	// The help text names the same agents.
	for _, n := range names {
		spec, _ := harness.Get(n)
		if arg := sandboxcli.HarnessArg(spec); !strings.Contains(cmd.Long, arg) {
			t.Errorf("run help does not name %q", arg)
		}
	}
}

// --- consolidated from substrate_run_profile_gap0527_test.go ---

// GAP-0527: a contractor (group dc-r102-contractors, profile ops) whose
// login saved --default-profile eng ran "run claude" with no --profile and
// got "you may not use that profile ... leave --profile out", while policy
// show said ops and "run claude --profile ops" worked. The cluster resolves
// the person's profile from their token groups; the launcher sent the
// login's saved default, which is not theirs. That saved default is a
// preference: refused, the run asks again with no profile and the cluster
// picks the person's own. A profile the person named is not replaced, and a
// person with no profile at all is told so instead of "leave --profile out".
func TestRunLoginDefaultProfileNotTheCallersGAP0527(t *testing.T) {
	t.Setenv("DEFENSECLAW_SUBSTRATE_PROFILE", "")
	t.Setenv("DEFENSECLAW_SUBSTRATE_TEMPLATE", "")
	var mu sync.Mutex
	var sent []string
	assigned := "ops"
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"POST actors": func(w http.ResponseWriter, r *http.Request) {
			var req api.CreateRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			sent = append(sent, req.Profile)
			own := assigned
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			// The gateway's rule: no profile is the caller's own; a named
			// one must be it.
			if own == "" || (req.Profile != "" && req.Profile != own) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"Forbidden","reason":"profile_not_allowed"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.Actor{Atespace: "dc-ops", Name: req.Name, Profile: own})
		},
	}}
	useFakeAdmin(t, f) // the login context saved profile eng
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Ctx.Profile != "eng" {
		t.Fatalf("fixture: the login context saves profile %q, want eng", s.Ctx.Profile)
	}
	got := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), sent...)
	}
	create := func(fl *substrateRunFlags) (api.Actor, string, error) {
		t.Helper()
		target, err := resolveSubstrateRunTarget(s, fl, "claude")
		if err != nil {
			t.Fatal(err)
		}
		cmd := &cobra.Command{}
		var errOut strings.Builder
		cmd.SetOut(new(strings.Builder))
		cmd.SetErr(&errOut)
		mu.Lock()
		sent = nil
		mu.Unlock()
		a, err := substrateCreate(t.Context(), cmd, s, target, fl, api.CreateRequest{Name: "j26pf"}, "")
		return a, errOut.String(), err
	}

	a, out, err := create(&substrateRunFlags{})
	if err != nil {
		t.Fatalf("run with no --profile after a login that saved another's profile: %v (sent %v)", err, got())
	}
	if ps := got(); a.Atespace != "dc-ops" || len(ps) != 2 || ps[0] != "eng" || ps[1] != "" {
		t.Fatalf("started in %q, profiles sent %v; want dc-ops after [eng, \"\"]", a.Atespace, ps)
	}
	for _, want := range []string{"default profile eng from login is not one you may use", "profile ops"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}

	// A profile the person named is theirs to fix: it is not replaced.
	if _, _, err := create(&substrateRunFlags{profile: "eng"}); err == nil || len(got()) != 1 || !strings.Contains(err.Error(), "you may not use that profile") {
		t.Fatalf("--profile eng: err %v, sent %v; want one refused create", err, got())
	}

	// Nobody's profile: the answer says so, not "leave --profile out".
	mu.Lock()
	assigned = ""
	mu.Unlock()
	_, _, err = create(&substrateRunFlags{})
	if err == nil || strings.Contains(err.Error(), "leave --profile out") || !strings.Contains(err.Error(), "no profile that runs agents is assigned to you") {
		t.Fatalf("no profile at all: %v", err)
	}
}

// --- consolidated from substrate_run_signin_ack_gap0482_test.go ---

// GAP-0482: in open source, run amp printed the cluster's sign-in warning
// after the actor was made and the folder was being uploaded, and asked
// nothing. The cluster now answers an unacknowledged create 428
// signin_ack_required with the warning and makes nothing; the launcher
// shows it and asks first. No sends nothing more, --yes and a yes send the
// create again with acknowledge_signin, and a batch or a run with no
// terminal needs --yes. At the base the 428 was a plain failure: no
// question, no second create.
func TestRunAsksBeforeASigninAgentStartsGAP0482(t *testing.T) {
	const warning = "Amp signs in with a vendor account. Its sign-in token is stored in this actor and kept in every snapshot of it."
	var mu sync.Mutex
	var acks []bool
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"POST actors": func(w http.ResponseWriter, r *http.Request) {
			var req api.CreateRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			acks = append(acks, req.AcknowledgeSignin)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if !req.AcknowledgeSignin {
				w.WriteHeader(http.StatusPreconditionRequired)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "Precondition Required", "reason": "signin_ack_required", "message": warning})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.Actor{Atespace: "eng-web", Name: req.Name, Profile: req.Profile, Warnings: []string{warning}})
		},
	}}
	useFakeAdmin(t, f)
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	target, err := resolveSubstrateRunTarget(s, &substrateRunFlags{}, "amp")
	if err != nil {
		t.Fatal(err)
	}
	oldInteractive := substrateInteractive
	t.Cleanup(func() { substrateInteractive = oldInteractive })

	run := func(interactive bool, in string, flags *substrateRunFlags, req api.CreateRequest) (string, error) {
		t.Helper()
		mu.Lock()
		acks = nil
		mu.Unlock()
		substrateInteractive = func() bool { return interactive }
		cmd := &cobra.Command{}
		var errOut strings.Builder
		cmd.SetIn(strings.NewReader(in))
		cmd.SetOut(new(strings.Builder))
		cmd.SetErr(&errOut)
		_, err := substrateCreate(t.Context(), cmd, s, target, flags, req, "")
		return errOut.String(), err
	}
	exitCode := func(err error) int {
		var ec *cliusage.ExitCodeError
		if errors.As(err, &ec) {
			return ec.ExitCode()
		}
		return -1
	}
	sent := func() []bool {
		mu.Lock()
		defer mu.Unlock()
		return append([]bool(nil), acks...)
	}

	// No: the warning, the question, and nothing created.
	out, err := run(true, "n\n", &substrateRunFlags{}, api.CreateRequest{Name: "amp"})
	if err == nil || exitCode(err) != 1 || !strings.Contains(err.Error(), "nothing was created") {
		t.Fatalf("answer n: err %v (exit %d)", err, exitCode(err))
	}
	if !strings.Contains(out, "Warning: "+warning) || !strings.Contains(out, "Start Amp anyway? [y/N]") || strings.Contains(out, "Started ") {
		t.Fatalf("answer n: output %q", out)
	}
	if got := sent(); len(got) != 1 || got[0] {
		t.Fatalf("answer n: creates sent %v, want one without acknowledge_signin", got)
	}

	// Yes: the create goes again with the acknowledgement; the warning is
	// shown once, before the actor exists.
	out, err = run(true, "y\n", &substrateRunFlags{}, api.CreateRequest{Name: "amp"})
	if err != nil {
		t.Fatalf("answer y: %v", err)
	}
	if got := sent(); len(got) != 2 || got[0] || !got[1] {
		t.Fatalf("answer y: creates sent %v, want [false true]", got)
	}
	if strings.Count(out, warning) != 1 || strings.Index(out, warning) > strings.Index(out, "Started ") {
		t.Fatalf("answer y: the warning must come once, before Started: %q", out)
	}

	// --yes answers it without a terminal.
	out, err = run(false, "", &substrateRunFlags{yes: true}, api.CreateRequest{Name: "amp"})
	if err != nil || !strings.Contains(out, "Acknowledged with --yes.") {
		t.Fatalf("--yes: err %v, output %q", err, out)
	}
	if got := sent(); len(got) != 2 || !got[1] {
		t.Fatalf("--yes: creates sent %v", got)
	}

	// No terminal and no --yes: refused with the warning and the fix.
	_, err = run(false, "", &substrateRunFlags{}, api.CreateRequest{Name: "amp", Task: "fix it", Unattended: true})
	if err == nil || exitCode(err) != 2 || !strings.Contains(err.Error(), warning) || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("no terminal: err %v (exit %d)", err, exitCode(err))
	}
	if got := sent(); len(got) != 1 || got[0] {
		t.Fatalf("no terminal: creates sent %v", got)
	}

	// A batch never asks on the terminal: it needs --yes.
	_, err = run(true, "y\n", &substrateRunFlags{}, api.CreateRequest{Name: "amp-1", Task: "fix it", BatchID: "b-1", Unattended: true})
	if err == nil || exitCode(err) != 2 || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("batch: err %v (exit %d)", err, exitCode(err))
	}
	if got := sent(); len(got) != 1 || got[0] {
		t.Fatalf("batch: creates sent %v", got)
	}
}

// --- consolidated from substrate_run_template_gap0469_test.go ---

// GAP-0469: after a login that saved the claude template, run codex sent
// that template and failed with a bare 400 connector_mismatch. The login's
// default template is the default for its own agent: another agent runs
// its own template, with a note; a template someone named still fails,
// with the fix.
func TestRunAnotherAgentAfterLoginUsesItsOwnTemplateGAP0469(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"POST actors": func(w http.ResponseWriter, r *http.Request) {
			var req api.CreateRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			sent = append(sent, req.Template)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if req.Template != "codex" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"Bad Request","reason":"connector_mismatch"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.Actor{Atespace: "eng-web", Name: req.Name, Profile: req.Profile})
		},
	}}
	useFakeAdmin(t, f)
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Ctx.Template = "claude"
	target, err := resolveSubstrateRunTarget(s, &substrateRunFlags{}, "codex")
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	var errOut strings.Builder
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(&errOut)
	if _, err := substrateCreate(t.Context(), cmd, s, target, &substrateRunFlags{}, api.CreateRequest{Name: "x"}, ""); err != nil {
		t.Fatalf("run codex after a claude login: %v", err)
	}
	if len(sent) != 2 || sent[0] != "claude" || sent[1] != "codex" || !strings.Contains(errOut.String(), "using codex") {
		t.Fatalf("templates sent %v, output %q", sent, errOut.String())
	}

	// A template the person named is not replaced.
	sent = nil
	named, err := resolveSubstrateRunTarget(s, &substrateRunFlags{template: "claude"}, "codex")
	if err != nil {
		t.Fatal(err)
	}
	_, err = substrateCreate(t.Context(), cmd, s, named, &substrateRunFlags{}, api.CreateRequest{Name: "y"}, "")
	if err == nil || !strings.Contains(err.Error(), "--template") || len(sent) != 1 {
		t.Fatalf("a named template: err %v, sent %v", err, sent)
	}
}

// --- consolidated from substrate_serve_gap0275_test.go ---

// GAP-0275: a Substrate gateway pod keeps its audit store in a pod volume,
// lost when the pod is replaced. Without an export destination the gateway
// says so once at start, and names the durable path.
func TestGAP0275SubstrateGatewayWarnsWithoutAnExportDestination(t *testing.T) {
	dataDir := t.TempDir()
	cases := map[string]struct {
		destinations string
		warn         bool
	}{
		"none":         {"", true},
		"console only": {"  destinations:\n    - name: out\n      kind: console\n", true},
		"disabled otlp": {"  destinations:\n    - name: off\n      kind: otlp\n      enabled: false\n" +
			"      endpoint: collector.example.com:4317\n", true},
		"otlp":       {"  destinations:\n    - name: otel\n      kind: otlp\n      endpoint: collector.example.com:4317\n", false},
		"splunk_hec": {"  destinations:\n    - name: hec\n      kind: splunk_hec\n      endpoint: https://splunk.example.com:8088/services/collector/event\n      token_env: PATH\n", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			raw := []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\nobservability:\n%s", dataDir, tc.destinations))
			if tc.destinations == "" {
				raw = []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\n", dataDir))
			}
			line := substrateAuditExportWarningFor("config.yaml", raw, dataDir)
			if tc.warn != (line != "") {
				t.Fatalf("warning %q, want warn=%t", line, tc.warn)
			}
			if tc.warn && (!strings.Contains(line, "lost when the pod restarts") || !strings.Contains(line, "observability.destinations")) {
				t.Fatalf("warning %q does not name the loss and the fix", line)
			}
		})
	}
}

// GAP-0286: the chart's try-out collector keeps nothing, so it is not an
// audit record: alone it gets its own warning; next to a real one, none.
func TestGAP0286ChartCollectorIsNotADurableExport(t *testing.T) {
	dataDir := t.TempDir()
	collector := "    - name: chart-collector\n      kind: otlp\n      protocol: http/protobuf\n" +
		"      endpoint: http://defenseclaw-otel-collector.dc.svc:4318\n      tls: {insecure: true}\n" +
		"      network_safety: {allow_private_networks: true}\n"
	only := substrateAuditExportWarningFor("config.yaml",
		[]byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\nobservability:\n  destinations:\n%s", dataDir, collector)), dataDir)
	if !strings.Contains(only, "the only export destination is chart-collector") || !strings.Contains(only, "keeps nothing") {
		t.Fatalf("chart-collector alone: %q", only)
	}
	both := substrateAuditExportWarningFor("config.yaml",
		[]byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\nobservability:\n  destinations:\n%s"+
			"    - name: siem\n      kind: otlp\n      endpoint: collector.example.com:4317\n", dataDir, collector)), dataDir)
	if both != "" {
		t.Fatalf("with a real destination: %q", both)
	}
}

// --- consolidated from substrate_serve_gap0299_test.go ---

// TestGAP0299OwnChartCollectorDestinationIsADurableExport: the chart keeps
// an operator's own destination named chart-collector, so only the chart's
// collector (its in-cluster Service) gets the try-out warning; a destination
// of that name pointing at a real collector gets none.
func TestGAP0299OwnChartCollectorDestinationIsADurableExport(t *testing.T) {
	dataDir := t.TempDir()
	warn := func(endpoint string) string {
		dest := "    - name: chart-collector\n      kind: otlp\n      protocol: http/protobuf\n" +
			"      endpoint: " + endpoint + "\n      network_safety: {allow_private_networks: true}\n"
		if strings.HasPrefix(endpoint, "http://") {
			dest += "      tls: {insecure: true}\n"
		}
		raw := []byte(fmt.Sprintf("config_version: 9\ndata_dir: %q\nobservability:\n  destinations:\n%s", dataDir, dest))
		// The warning is "" for a source that does not compile too: make
		// sure each case is a destination the export really runs.
		if _, err := config.ParseCompileObservabilityV8("config.yaml", raw, config.ObservabilityV8CompileOptions{DefaultDataDir: dataDir}); err != nil {
			t.Fatalf("%s does not compile: %v", endpoint, err)
		}
		return substrateAuditExportWarningFor("config.yaml", raw, dataDir)
	}
	for _, own := range []string{
		"https://otel.example.com:4318",
		"http://otel-collector.observability.svc:4318",
		"http://defenseclaw-otel-collector.dc.svc.cluster.example:4318",
		"http://defenseclaw-otel-collector.dc.svc:4319",
	} {
		if line := warn(own); line != "" {
			t.Errorf("own destination chart-collector at %s: got warning %q", own, line)
		}
	}
	for _, chart := range []string{
		"http://defenseclaw-otel-collector.dc.svc:4318",
		"http://defenseclaw-otel-collector.defenseclaw-system.svc:4318",
	} {
		if line := warn(chart); !strings.Contains(line, "the only export destination is chart-collector") {
			t.Errorf("the chart's collector at %s: warning %q", chart, line)
		}
	}
}

// --- consolidated from substrate_serve_gap0405_test.go ---

// GAP-0405 / B1 D1-6: an echo-host binding is dropped by the controller and
// failed by the doctor, so the start line is left only for a secret whose
// entry keeps the echo with inject.allow_echo; it names the hosts, never the
// source.
func TestSubstrateEchoHostWarningsGAP0405(t *testing.T) {
	secret := func(name string, allow bool, hosts ...string) config.SubstrateSecret {
		return config.SubstrateSecret{Name: name, Source: "ate-secret://k8s.io/default/ns/tok-" + name,
			Inject: config.SubstrateSecretInject{Hosts: hosts, Header: "Authorization", Prefix: "Bearer ", AllowEcho: allow}}
	}
	lines := substrateEchoHostWarnings([]config.SubstrateSecret{
		secret("github", true, "api.github.com"),
		secret("j45", true, "httpbin.org", "eu.httpbin.org", "httpbin.org"),
		secret("hooks", false, "*.pipedream.net"),
		secret("corp", true, "echo.corp.example"),
	}, []string{"echo.corp.example"})
	if len(lines) != 2 {
		t.Fatalf("%d warnings, want 2 (j45, corp): %q", len(lines), lines)
	}
	if !strings.Contains(lines[0], "secret j45 is injected on httpbin.org, *.httpbin.org,") ||
		!strings.Contains(lines[0], "inject.allow_echo") || strings.Contains(lines[0], "ate-secret://") {
		t.Errorf("j45 warning %q", lines[0])
	}
	if !strings.Contains(lines[1], "secret corp is injected on echo.corp.example") {
		t.Errorf("corp warning %q", lines[1])
	}
	if got := substrateEchoHostWarnings(nil, nil); got != nil {
		t.Errorf("warnings with no secrets: %q", got)
	}
}

// --- consolidated from substrate_signin_msg_gap0262_test.go ---

// GAP-0262: a sign-in the gateway cannot check names the cause class and
// points at the administrator's doctor; other reasons keep their words.
func TestSignInServerCauseMessageGAP0262(t *testing.T) {
	for reason, want := range map[string]string{
		identity.IssuerUnreachable:  "cannot reach the sign-in server",
		identity.IssuerTLSName:      "certificate does not name",
		identity.IssuerTLSUntrusted: "not trusted",
		identity.IssuerMismatch:     "another issuer",
	} {
		msg := substrateAPIMessage(&api.Error{Status: 503, Reason: reason})
		if !strings.Contains(msg, want) || !strings.Contains(msg, reason) || !strings.Contains(msg, "doctor --cluster") {
			t.Errorf("%s: %q", reason, msg)
		}
	}
	if msg := substrateAPIMessage(&api.Error{Status: 403, Reason: "profile_not_allowed"}); strings.Contains(msg, "sign-in server") {
		t.Errorf("other reason: %q", msg)
	}
}

// --- consolidated from substrate_undo_asks_gap0415_test.go ---

// GAP-0415: after undo the launcher closes the agent's pending asks (the
// request they held went with the folder it put back), and only that
// agent's.
func TestGAP0415UndoClosesTheAgentsAsks(t *testing.T) {
	var denied []string
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET asks": jsonReply(map[string]any{"asks": []map[string]any{
			{"id": "k1", "atespace": "eng-web", "actor": "fix-tests-1", "tool": "curl"},
			{"id": "k2", "atespace": "eng-web", "actor": "other", "tool": "curl"},
		}}),
		"POST asks/k1": func(w http.ResponseWriter, _ *http.Request) {
			denied = append(denied, "k1")
			w.WriteHeader(http.StatusNoContent)
		},
		"POST asks/k2": func(w http.ResponseWriter, _ *http.Request) {
			denied = append(denied, "k2")
			w.WriteHeader(http.StatusNoContent)
		},
	}}
	useFakeAdmin(t, f)
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := substrateCloseAsks(context.Background(), s.Client, api.Actor{Atespace: "eng-web", Name: "fix-tests-1"}, "undo")
	if n != 1 || len(denied) != 1 || denied[0] != "k1" {
		t.Fatalf("closed %d: %v", n, denied)
	}
}

// GAP-0415: a revert closes the actor's pending asks, as a crash and a
// delete do.
func TestGAP0415RevertClosesPendingAsks(t *testing.T) {
	store := asks.NewMemory()
	ctx := context.Background()
	_, _ = store.OpenAsk(ctx, asks.Ask{Atespace: "eng-web", Actor: "a1", UID: wireUID1, OwnerID: "o", Host: "example.com"})
	h := substrateLifecycleClosesAsks(func(context.Context, chainstate.LifecycleEvent) (chainstate.LifecycleResult, error) {
		return chainstate.LifecycleResult{}, nil
	}, store, nil, nil)
	if _, err := h(ctx, chainstate.LifecycleEvent{Actor: chainstate.Actor{Atespace: "eng-web", UID: wireUID1}, Event: chainstate.LifecycleReverted}); err != nil {
		t.Fatal(err)
	}
	if p := store.Pending(); len(p) != 0 {
		t.Fatalf("a reverted actor's ask stays pending: %v", p)
	}
}
