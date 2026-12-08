// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package sandboxapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

type recorded struct {
	method, path, query string
	header              http.Header
	body                string
}

func testServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*Client, *[]recorded) {
	t.Helper()
	var calls []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(body)})
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return NewClient(srv.URL+"/", "master-token"), &calls
}

func TestClientRequests(t *testing.T) {
	c, calls := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == PathSandboxes && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []Sandbox{{Name: "a"}, {Name: "b"}}})
		case r.URL.Path == PathSandboxes && r.Method == http.MethodPost:
			var req CreateRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(Sandbox{Name: req.Name, Harness: req.Harness, Phase: "ready"})
		case strings.HasPrefix(r.URL.Path, PathApprovals):
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{"approvals": []Approval{{ID: "ap_1"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(ApprovalResult{Approval: Approval{ID: "ap_1", Status: ApprovalQueued}})
		default:
			_, _ = io.WriteString(w, `{"name":"x","deleted":true}`)
		}
	})
	ctx := context.Background()
	if list, err := c.List(ctx); err != nil || len(list) != 2 {
		t.Fatalf("list = %v, %v", list, err)
	}
	if sb, err := c.Create(ctx, CreateRequest{Name: "box", Harness: "claudecode", Project: "/p"}); err != nil || sb.Name != "box" || sb.Phase != "ready" {
		t.Fatalf("create = %+v, %v", sb, err)
	}
	_, delErr := c.Delete(ctx, "box", DeleteRequest{KeepSnapshot: true})
	_, stopErr := c.Stop(ctx, "box")
	if delErr != nil || stopErr != nil {
		t.Fatalf("delete = %v, stop = %v", delErr, stopErr)
	}
	if asks, err := c.Approvals(ctx, "box"); err != nil || len(asks) != 1 {
		t.Fatalf("approvals = %v, %v", asks, err)
	}
	if res, err := c.Decide(ctx, "ap_1", ApprovalDecision{Decision: DecisionApprove, Always: true}); err != nil || res.Approval.Status != ApprovalQueued {
		t.Fatalf("decide = %+v, %v", res, err)
	}

	want := []string{"GET " + PathSandboxes + "?", "POST " + PathSandboxes + "?", "DELETE " + PathSandboxes + "/box?",
		"POST " + PathSandboxes + "/box/stop?", "GET " + PathApprovals + "?sandbox=box", "POST " + PathApprovals + "/ap_1?"}
	if len(*calls) != len(want) {
		t.Fatalf("calls = %+v", *calls)
	}
	for i, call := range *calls {
		if got := call.method + " " + call.path + "?" + call.query; got != want[i] {
			t.Fatalf("call %d = %s, want %s", i, got, want[i])
		}
		if call.header.Get("Authorization") != "Bearer master-token" || call.header.Get(ClientHeader) != ClientName ||
			(call.method != http.MethodGet && !strings.Contains(call.header.Get("Content-Type"), "application/json")) {
			t.Fatalf("%s %s headers = %v", call.method, call.path, call.header)
		}
	}
	if !strings.Contains((*calls)[2].body, `"keep_snapshot":true`) || !strings.Contains((*calls)[5].body, `"always":true`) {
		t.Fatalf("bodies = %q %q", (*calls)[2].body, (*calls)[5].body)
	}
}

func TestClientErrors(t *testing.T) {
	c, _ := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PathStatus:
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(Error{Code: CodeAdminViolation, Message: AdminMessage,
				Violation: &Violation{Key: "egress.unblock", Admin: true}})
		case PathSandboxes:
			http.Error(w, "plain failure", http.StatusBadGateway)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		}
	})
	var e *Error
	if _, err := c.Status(context.Background()); !errors.As(err, &e) || e.Code != CodeAdminViolation || e.Status != http.StatusForbidden || e.Violation == nil || !e.Violation.Admin {
		t.Fatalf("admin error = %#v", err)
	}
	if _, err := c.List(context.Background()); !IsCode(err, CodeUpstream) || !strings.Contains(err.Error(), "plain failure") {
		t.Fatalf("plain error = %v", err)
	}
	if _, err := c.Get(context.Background(), "x"); !errors.As(err, &e) || e.Status != http.StatusUnauthorized || e.Message != "unauthorized" {
		t.Fatalf("auth error = %#v", err)
	}

	down := NewClient("http://127.0.0.1:1", "t")
	down.HTTP = &http.Client{Timeout: time.Second}
	if _, err := down.Status(context.Background()); !IsCode(err, CodeUnavailable) {
		t.Fatalf("unreachable = %v", err)
	}
}

func TestClientActivity(t *testing.T) {
	c, calls := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("follow") != "true" {
			_ = json.NewEncoder(w).Encode(map[string]any{"events": []ActivityEvent{{Seq: 1, Kind: ActivityEgressBlocked}}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, Heartbeat)
		for i := uint64(5); i < 8; i++ {
			_ = WriteEvent(w, ActivityEvent{Seq: i, Kind: ActivityEgressAllowed, Host: "h"})
		}
	})
	var got []uint64
	if err := c.Activity(context.Background(), ActivityQuery{Sandbox: "box"}, func(ev ActivityEvent) error {
		got = append(got, ev.Seq)
		return nil
	}); err != nil || len(got) != 1 {
		t.Fatalf("buffered = %v, %v", got, err)
	}
	got = nil
	stop := errors.New("stop")
	err := c.Activity(context.Background(), ActivityQuery{Sandbox: "box", Since: 4, Follow: true}, func(ev ActivityEvent) error {
		got = append(got, ev.Seq)
		if ev.Seq == 6 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || len(got) != 2 {
		t.Fatalf("stream = %v, %v", got, err)
	}
	last := (*calls)[len(*calls)-1]
	if last.header.Get("Accept") != "text/event-stream" || last.query != "follow=true&sandbox=box&since=4" {
		t.Fatalf("stream request = %+v", last)
	}
}

func TestQueryRoundTrips(t *testing.T) {
	if got := ParseExplainQuery(url.Values{"backend": {"  "}, "sandbox": {"old"}}); got.Backend != "" {
		t.Fatalf("blank backend selector changed named explanation ownership: %q", got.Backend)
	}
	req := ExplainRequest{Harness: "claudecode", Pack: "balanced", Project: "/p", Copy: true, Unmask: []string{".env.local", "a"}}
	if got := ParseExplainQuery(req.Query()); got.Harness != req.Harness || got.Pack != req.Pack || !got.Copy || len(got.Unmask) != 2 || got.Run != nil {
		t.Fatalf("explain = %+v", got)
	}
	// A run's inputs round-trip, a value holding "=" too; a run with none
	// is still a run (it renders with none, not the newest sandbox's).
	req.Run = &ExplainRun{Env: map[string]string{"ANTHROPIC_BASE_URL": "http://h:1/?a=b", "ANTHROPIC_MODEL": ""},
		EnvWithheld: []string{"ANTHROPIC_AUTH_TOKEN"}, Credentials: []string{"ANTHROPIC_API_KEY", "GH_TOKEN"},
		LLMProfile: "defenseclaw-anthropic", BedrockRegion: "us-west-2"}
	if got := ParseExplainQuery(req.Query()); !reflect.DeepEqual(got.Run, req.Run) {
		t.Fatalf("explain run = %+v, want %+v", got.Run, req.Run)
	}
	req.Run = &ExplainRun{}
	if got := ParseExplainQuery(req.Query()); !reflect.DeepEqual(got.Run, req.Run) {
		t.Fatalf("explain of a run without inputs = %+v", got.Run)
	}
	q, err := ParseActivityQuery(url.Values{"since": {"3"}, "follow": {"1"}, "sandbox": {"b"}}, "")
	if err != nil || q.Since != 3 || !q.Follow || q.Sandbox != "b" {
		t.Fatalf("activity = %+v, %v", q, err)
	}
	if q, _ := ParseActivityQuery(url.Values{"since": {"3"}}, " 9 "); q.Since != 9 {
		t.Fatalf("Last-Event-ID ignored: %+v", q)
	}
	if _, err := ParseActivityQuery(url.Values{"since": {"x"}}, ""); !IsCode(err, CodeInvalid) {
		t.Fatalf("bad since: %v", err)
	}
}

func TestReadEventsMultiline(t *testing.T) {
	stream := ": hello\n\nid: 1\nevent: activity\ndata: {\"seq\":1,\ndata: \"kind\":\"k\"}\n\n"
	var got []ActivityEvent
	if err := ReadEvents(strings.NewReader(stream), func(ev ActivityEvent) error { got = append(got, ev); return nil }); err != nil ||
		len(got) != 1 || got[0].Seq != 1 || got[0].Kind != "k" {
		t.Fatalf("events = %+v, %v", got, err)
	}
	if err := ReadEvents(strings.NewReader("data: {bad\n\n"), func(ActivityEvent) error { return nil }); err == nil {
		t.Fatal("malformed event accepted")
	}
}

func TestErrorStatus(t *testing.T) {
	for code, status := range map[string]int{
		CodeDisabled: 503, CodeUnavailable: 503, CodeInvalid: 400, CodeNotFound: 404, CodeConflict: 409,
		CodeAdminViolation: 403, CodePolicyViolation: 403, CodePolicyRejected: 422, CodeUpstream: 502, CodeInternal: 500,
		CodeImageUnavailable: 409, CodePackInvalid: 400, CodeRuleUnenforceable: 400,
	} {
		if got := (&Error{Code: code}).HTTPStatus(); got != status {
			t.Errorf("%s = %d, want %d", code, got, status)
		}
	}
	if got := (&Error{Code: CodeInvalid, Status: 413}).HTTPStatus(); got != 413 {
		t.Fatalf("explicit status = %d", got)
	}
	if AsError(nil) != nil || AsError(errors.New("x")).Code != CodeInternal {
		t.Fatal("AsError")
	}
}

func TestClientForConfig(t *testing.T) {
	t.Setenv("DEFENSECLAW_GATEWAY_TOKEN", "")
	t.Setenv("OPENCLAW_GATEWAY_TOKEN", "")
	cfg := &config.Config{}
	cfg.Gateway.Token = "tok"
	cfg.Gateway.APIPort = 19000
	c, err := ClientForConfig(cfg)
	if err != nil || c.Token != "tok" || !strings.HasSuffix(c.BaseURL, ":19000") || !strings.HasPrefix(c.BaseURL, "http://") {
		t.Fatalf("client = %+v, %v", c, err)
	}
	if _, err := ClientForConfig(&config.Config{}); err == nil {
		t.Fatal("client without a token")
	}
}

// Ready works across daemon versions: a daemon of DefenseClaw 1.0.3 or
// older decodes POST ready as an empty object and refuses any field, so the
// client sends the harness first and, on that refusal only, the empty
// object it takes. A current daemon gets the harness once, a ready that
// names no agent is sent once anywhere, and any other refusal is the answer.
func TestReadyAcrossDaemonVersions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		harness string
		strict  bool
		refuse  string
		want    []string
		ok      bool
	}{
		{name: "1.0.3 daemon", harness: "codex", strict: true, want: []string{`{"harness":"codex"}`, `{}`}, ok: true},
		{name: "current daemon", harness: "codex", want: []string{`{"harness":"codex"}`}, ok: true},
		{name: "no agent named", strict: true, want: []string{`{}`}, ok: true},
		{name: "current daemon refuses the agent", harness: "codex", refuse: "a supported sandbox harness is required to ready OpenShell",
			want: []string{`{"harness":"codex"}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				bodies = append(bodies, strings.TrimSpace(string(raw)))
				fail := func(e *Error) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(e.HTTPStatus())
					_ = json.NewEncoder(w).Encode(e)
				}
				if tc.strict {
					// The 1.0.3 handler: var req struct{} decoded with
					// DisallowUnknownFields (decodeSandboxBody).
					dec := json.NewDecoder(bytes.NewReader(raw))
					dec.DisallowUnknownFields()
					var none struct{}
					if err := dec.Decode(&none); err != nil && !errors.Is(err, io.EOF) {
						fail(Errorf(CodeInvalid, "invalid JSON body: %v", err))
						return
					}
				}
				if tc.refuse != "" {
					fail(Errorf(CodeInvalid, "%s", tc.refuse))
					return
				}
				_ = json.NewEncoder(w).Encode(Status{Enabled: true, Available: true})
			}))
			defer srv.Close()
			st, err := NewClient(srv.URL, "t").Ready(context.Background(), ReadyRequest{Harness: tc.harness})
			if tc.ok != (err == nil) || (err == nil && (st == nil || !st.Available)) {
				t.Fatalf("Ready = %+v, %v", st, err)
			}
			if !reflect.DeepEqual(bodies, tc.want) {
				t.Fatalf("requests = %q, want %q", bodies, tc.want)
			}
		})
	}
}

// startRequest103 is StartRequest as DefenseClaw 1.0.3 decodes it: every
// field but end_vm, which 1.0.4 added.
type startRequest103 struct {
	NoSnapshot  bool           `json:"no_snapshot,omitempty"`
	NewSnapshot bool           `json:"new_snapshot,omitempty"`
	LLM         *LLMCredential `json:"llm,omitempty"`
	Snapshot    time.Time      `json:"snapshot_created_at,omitzero"`
}

// Start works across daemon versions as Ready does: a daemon of DefenseClaw
// 1.0.3 or older decodes POST start strictly and refuses end_vm, the field
// of `start --end-vm`; it refuses no start of an ended MicroVM either, so
// on that refusal only the start goes again without the field. A current
// daemon gets one request, a start without end_vm is sent once anywhere,
// and any other refusal is the answer.
func TestStartAcrossDaemonVersions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		strict bool
		endVM  bool
		refuse string
		want   []string
		ok     bool
	}{
		{name: "1.0.3 daemon, --end-vm", strict: true, endVM: true, want: []string{`{"new_snapshot":true,"end_vm":true}`, `{"new_snapshot":true}`}, ok: true},
		{name: "1.0.3 daemon, plain start", strict: true, want: []string{`{"new_snapshot":true}`}, ok: true},
		{name: "current daemon, --end-vm", endVM: true, want: []string{`{"new_snapshot":true,"end_vm":true}`}, ok: true},
		{name: "current daemon refuses", endVM: true, refuse: "sandbox box was not started", want: []string{`{"new_snapshot":true,"end_vm":true}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				bodies = append(bodies, strings.TrimSpace(string(raw)))
				fail := func(e *Error) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(e.HTTPStatus())
					_ = json.NewEncoder(w).Encode(e)
				}
				if tc.strict {
					dec := json.NewDecoder(bytes.NewReader(raw))
					dec.DisallowUnknownFields()
					var req startRequest103
					if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
						fail(Errorf(CodeInvalid, "invalid JSON body: %v", err))
						return
					}
				}
				if tc.refuse != "" {
					fail(Errorf(CodeConflict, "%s", tc.refuse))
					return
				}
				_ = json.NewEncoder(w).Encode(Sandbox{Name: "box", Phase: "ready"})
			}))
			defer srv.Close()
			sb, err := NewClient(srv.URL, "t").Start(context.Background(), "box", StartRequest{NewSnapshot: true, EndVM: tc.endVM})
			if tc.ok != (err == nil) || (err == nil && (sb == nil || sb.Phase != "ready")) {
				t.Fatalf("Start = %+v, %v", sb, err)
			}
			if !reflect.DeepEqual(bodies, tc.want) {
				t.Fatalf("requests = %q, want %q", bodies, tc.want)
			}
		})
	}
}

// GAP-0902: a 1.0.4 daemon refuses the stop of a MicroVM whose sync failed
// (CodeUnsynced) unless the user accepted the loss
// (StopRequest.DiscardUnsynced). A 1.0.3 daemon decodes the stop's body
// strictly into an empty struct, so it refuses the field: the stop the user
// accepted goes again without it (that daemon holds no stop back). A plain
// stop sends the same {} as before, and a refusal other than the unknown
// field is returned as it is.
func TestStopAcrossDaemonVersions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		strict   bool
		discard  bool
		unsynced bool
		want     []string
		code     string
	}{
		{name: "1.0.3 daemon, accepted loss", strict: true, discard: true, want: []string{`{"discard_unsynced":true}`, `{}`}},
		{name: "1.0.3 daemon, plain stop", strict: true, want: []string{`{}`}},
		{name: "current daemon, accepted loss", discard: true, unsynced: true, want: []string{`{"discard_unsynced":true}`}},
		{name: "current daemon refuses an unsynced stop", unsynced: true, want: []string{`{}`}, code: CodeUnsynced},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bodies []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				bodies = append(bodies, strings.TrimSpace(string(raw)))
				fail := func(e *Error) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(e.HTTPStatus())
					_ = json.NewEncoder(w).Encode(e)
				}
				dec := json.NewDecoder(bytes.NewReader(raw))
				if tc.strict {
					dec.DisallowUnknownFields()
					var req struct{}
					if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
						fail(Errorf(CodeInvalid, "invalid JSON body: %v", err))
						return
					}
				} else {
					var req StopRequest
					_ = dec.Decode(&req)
					if tc.unsynced && !req.DiscardUnsynced {
						fail(Errorf(CodeUnsynced, "sandbox box was not stopped"))
						return
					}
				}
				_ = json.NewEncoder(w).Encode(Sandbox{Name: "box", Phase: "stopped"})
			}))
			defer srv.Close()
			sb, err := NewClient(srv.URL, "t").StopWith(context.Background(), "box", StopRequest{DiscardUnsynced: tc.discard})
			if tc.code != "" {
				if !IsCode(err, tc.code) || AsError(err).HTTPStatus() != http.StatusConflict {
					t.Fatalf("StopWith = %+v, %v; want %s (409)", sb, err, tc.code)
				}
			} else if err != nil || sb == nil || sb.Phase != "stopped" {
				t.Fatalf("StopWith = %+v, %v", sb, err)
			}
			if !reflect.DeepEqual(bodies, tc.want) {
				t.Fatalf("requests = %q, want %q", bodies, tc.want)
			}
		})
	}
}
