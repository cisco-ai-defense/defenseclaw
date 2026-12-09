// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package extproc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/substrate/pushgrant"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/proto"
)

// --- consolidated from gap0188_test.go ---

func outageHarness(t *testing.T, unattended bool) (*harness, *time.Time) {
	t.Helper()
	h := newHarness(t, func(_ *Config, o *Options) { o.ChainChecker = fakeChecker{err: errors.New("leader down")} })
	if h.uids.uid == "" {
		h.uids.uid = "25a1da0f-1c9b-4ef7-8248-c276138c7f77"
	}
	h.uids.unattended = unattended
	clock := time.Now()
	h.eng.uids.now = func() time.Time { return clock }
	return h, &clock
}

func leaderDown(h *harness) {
	h.uids.mu.Lock()
	h.uids.err = errors.New("leader down")
	h.uids.mu.Unlock()
}

func TestUnattendedActorWhenTheLeaderIsDownGAP0188(t *testing.T) {
	ctx := context.Background()
	h, clock := outageHarness(t, true)
	if v := h.eng.DecideHeaders(ctx, req("eng-web", "GET", "example.com", "/")); v.Allow {
		t.Fatalf("lookup up, chain down: unattended allowed: %+v", v)
	}
	leaderDown(h)
	start := *clock
	for _, after := range []time.Duration{30 * time.Second, 61 * time.Second, 5 * time.Minute} {
		*clock = start.Add(after)
		v := h.eng.DecideHeaders(ctx, req("eng-web", "GET", "example.com", "/"))
		if v.Allow || v.Category != CategoryChainUnchecked || !v.Retryable {
			t.Fatalf("leader down %s: %+v", after, v)
		}
	}
}

func TestUnknownAttendanceCountsAsUnattendedGAP0188(t *testing.T) {
	h, _ := outageHarness(t, false)
	leaderDown(h) // a callout restart during the outage: nothing cached
	v := h.eng.DecideHeaders(context.Background(), req("eng-web", "GET", "example.com", "/"))
	if v.Allow || v.Category != CategoryChainUnchecked || !v.Retryable || !slices.Contains(v.Findings, "attendance_unknown") {
		t.Fatalf("unknown attendance during an outage: %+v", v)
	}
}

// An attended actor the callout knows keeps OSS auto's alert past the
// stale window (balanced defaults); its profile is the registration's.
func TestKnownAttendedActorKeepsTheAlertGAP0188(t *testing.T) {
	ctx := context.Background()
	h, clock := outageHarness(t, false)
	if v := h.eng.DecideHeaders(ctx, req("eng-web", "GET", "example.com", "/")); !v.Allow {
		t.Fatalf("lookup up, chain down: attended refused: %+v", v)
	}
	leaderDown(h)
	*clock = clock.Add(5 * time.Minute)
	v := h.eng.DecideHeaders(ctx, req("eng-web", "GET", "example.com", "/"))
	if !v.Allow || !v.Alert || slices.Contains(v.Findings, "attendance_unknown") ||
		!slices.Contains(v.Findings, "chain_unchecked:"+uncheckedLookup) {
		t.Fatalf("known attended actor during an outage: %+v", v)
	}
}

// --- consolidated from gap0339_callout_test.go ---

// substrate-1 GAP-0339: a request whose chain check saw an incomplete window
// (an unrecorded tool step of the actor) is refused where unchecked egress
// is (chain.failure_mode closed, or auto on a managed install or for an
// unattended actor), and allowed with an alert elsewhere.
func TestGAP0339UnrecordedStepRefusedWhereUncheckedIs(t *testing.T) {
	ctx := context.Background()
	why := "the actor's hook contract routes no tool-call lifecycle event \"preToolUse\""
	checker := fakeChecker{v: ChainVerdict{Unrecorded: why}}
	attended := newHarness(t, func(_ *Config, o *Options) { o.ChainChecker = checker })
	v := attended.eng.DecideHeaders(ctx, req("x", "GET", "example.com", "/"))
	if !v.Allow || !v.Alert || !slices.ContainsFunc(v.Findings, func(f string) bool { return strings.HasPrefix(f, "chain_unrecorded:") }) {
		t.Fatalf("attended open source actor, GET: %+v, want allowed with a chain_unrecorded alert", v)
	}
	// A send is refused in every mode (GAP-0601).
	for _, mode := range []string{"", FailureOpen} {
		h := newHarness(t, func(c *Config, o *Options) {
			o.ChainChecker = checker
			if mode != "" {
				c.Chain.FailureMode = mode
			}
		})
		v = h.eng.DecideHeaders(ctx, req("x", "POST", "example.com", "/"))
		if v.Allow || v.Category != CategoryChainUnchecked || v.Rule != uncheckedUnrecorded || !v.Retryable ||
			!strings.Contains(v.Reason, why) || !strings.Contains(v.Reason, "carry data out") {
			t.Fatalf("attended open source actor, POST, mode %q: %+v, want refused chain_unchecked/unrecorded_step", mode, v)
		}
	}
	closed := newHarness(t, func(c *Config, o *Options) { o.ChainChecker = checker; c.Chain.FailureMode = FailureClosed })
	v = closed.eng.DecideHeaders(ctx, req("x", "POST", "example.com", "/"))
	if v.Allow || v.Category != CategoryChainUnchecked || !strings.Contains(v.Reason, why) {
		t.Fatalf("failure_mode closed: %+v, want refused chain_unchecked with the reason", v)
	}
	managed := newHarness(t, func(c *Config, o *Options) { o.ChainChecker = checker; c.Managed = true })
	if v := managed.eng.DecideHeaders(ctx, req("x", "POST", "example.com", "/")); v.Allow || v.Category != CategoryChainUnchecked {
		t.Fatalf("managed: %+v, want refused", v)
	}
}

// --- consolidated from gap0387_unattended_ask_test.go ---

// GAP-0387: the callout can hold a request only for its message budget
// (under the egress filter's 2 s message timeout), so a pending ask an
// unattended run queued must tell the agent to wait and send the request
// again until the ask's expiry. Before, the refusal said "Tell the user ...
// Retry once they approve it": nobody watches an unattended run, so the
// agent ended its task 8 s later, before anyone could answer.
func TestGAP0387UnattendedPendingAskTellsTheAgentToWaitAndRetry(t *testing.T) {
	exp := time.Date(2026, 11, 17, 16, 5, 0, 0, time.UTC)
	var unattended atomic.Bool
	unattended.Store(true)
	// The gateway's callout ask route: the ask stays pending.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ask-9", "state": "pending", "unattended": unattended.Load(), "expires": exp})
	}))
	defer srv.Close()
	h := newHarness(t, nil)
	h.eng.asks = &AskClient{url: srv.URL, http: srv.Client(), poll: 5 * time.Millisecond}
	h.eng.cfg.Ask.Hold = 60 * time.Millisecond
	r := req("eng-web", "PUT", "files.example.io", "/")
	decide := func() (string, string) {
		t.Helper()
		v := h.eng.DecideHeaders(context.Background(), r)
		if v.Allow || v.Category != CategoryAskPending || v.AskID != "ask-9" {
			t.Fatalf("pending ask: %+v", v)
		}
		var body struct {
			Reason       string `json:"reason"`
			HowToUnblock string `json:"how_to_unblock"`
		}
		if err := json.Unmarshal(h.eng.refusalBody(r, v), &body); err != nil {
			t.Fatal(err)
		}
		return body.Reason, body.HowToUnblock
	}
	reason, hint := decide()
	for _, want := range []string{"ask-9", "Do not end the task", "send the same request again", "2026-11-17T16:05:00Z"} {
		if !strings.Contains(hint, want) {
			t.Fatalf("unattended how_to_unblock %q lacks %q", hint, want)
		}
	}
	if strings.Contains(hint, "Tell the user") || !strings.Contains(reason, "a person has been asked") {
		t.Fatalf("unattended refusal reads like an attended one: reason %q, hint %q", reason, hint)
	}
	// An attended (interactive) pending ask keeps its text.
	unattended.Store(false)
	if _, hint := decide(); !strings.Contains(hint, "Tell the user") || strings.Contains(hint, "Do not end the task") {
		t.Fatalf("attended pending ask hint: %q", hint)
	}
}

// --- consolidated from gap0516_test.go ---

// bigMCPPost is a POST to the MCP host that states a 2,000,000 byte body
// (the J29 stock-headers-only step 4 request).
func bigMCPPost(h *harness) *Request {
	m := mcpFramed(false, ":method", "POST", "content-type", "application/json", "content-length", strconv.Itoa(2000000))
	return h.eng.requestFrom(m, m.GetRequestHeaders())
}

// TestGAP0516StockFilterOverCapIsDecidedOnHeaders is substrate-1:GAP-0516.
// Under body_inspection auto with no body seen yet (stock Agent Substrate
// v1.0.0, the chart default), a POST over the cap to an MCP host is not
// refused as body_uninspectable / over_cap from its headers: it asks for
// its body like any other body there, and when the filter forwards it
// unread the event is the body_not_received alert every body on a stock
// filter gets, not body_over_cap.
func TestGAP0516StockFilterOverCapIsDecidedOnHeaders(t *testing.T) {
	h := newHarness(t, nil) // closed, auto, no body seen: as on cluster t29a
	if st := h.eng.BodyModeStatus(); st != "unknown" {
		t.Fatalf("body mode %s", st)
	}
	v := h.eng.DecideHeaders(context.Background(), bigMCPPost(h))
	if !v.Allow || !v.WantBody || v.BodyOverCap || v.Category == CategoryBodyUninspected {
		t.Fatalf("stated length over the cap, no body seen: %+v (want an allow that asks for the body)", v)
	}

	// Over the wire: the headers get the body override, and a stream that
	// ends without the body (the stock filter sent it on) is the usual alert.
	c := dial(t, h)
	s, cancel := open(t, c)
	r := exchange(t, s, mcpFramed(false, ":method", "POST", "content-type", "application/json",
		"content-length", strconv.Itoa(2000000)))
	if r.GetImmediateResponse() != nil || !proto.Equal(r.GetModeOverride(), overrideMode()) {
		cancel()
		t.Fatalf("headers: %v (want continue with the body override)", r)
	}
	_ = s.CloseSend()
	_, _ = s.Recv()
	cancel()
	ev := waitEvents(t, h.events, 1)[0]
	if ev.Decision != "allow" || !ev.Alert || ev.BodyOverCap || ev.BodyInspected ||
		!slices.Contains(ev.Findings, "body_not_received:"+signalEOF) || slices.Contains(ev.Findings, "body_over_cap") {
		t.Fatalf("event: %+v (want allow, alert body_not_received, no body_over_cap)", ev)
	}
}

// The filters that send bodies keep refusing a body over the cap: a body
// that comes over the cap is refused in DecideBody, and once a body has
// arrived (or with on or off) a stated length over the cap is refused on its
// headers, as before GAP-0516. A managed closed callout under auto still
// refuses an MCP request until a body has come (GAP-0146).
func TestGAP0516OverCapStillRefusedWhereBodiesAreSent(t *testing.T) {
	ctx := context.Background()
	big := bytes.Repeat([]byte("a"), (1<<20)+1)

	// The filter does send it (agent-substrate#3817): refused over the cap.
	h := newHarness(t, nil)
	r := bigMCPPost(h)
	v := h.eng.DecideHeaders(ctx, r)
	if v = h.eng.DecideBody(ctx, r, v, big); v.Allow || !v.BodyOverCap || v.Category != CategoryBodyUninspected {
		t.Fatalf("body over the cap arrived: %+v", v)
	}

	refused := map[string]func(*harness){
		"auto, a body seen": func(h *harness) { h.eng.body.arrived() },
		"on":                nil,
		"off":               nil,
	}
	for name, prep := range refused {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(c *Config, _ *Options) {
				switch name {
				case "on":
					c.BodyInspection = BodyOn
				case "off":
					c.BodyInspection = BodyOff
				}
			})
			if prep != nil {
				prep(h)
			}
			v := h.eng.DecideHeaders(ctx, bigMCPPost(h))
			if v.Allow || !v.BodyOverCap || v.Rule != whyOverCap || v.Category != CategoryBodyUninspected {
				t.Fatalf("%s: %+v (want refused over_cap)", name, v)
			}
			c := dial(t, h)
			s, cancel := open(t, c)
			defer cancel()
			r := exchange(t, s, mcpFramed(false, ":method", "POST", "content-type", "application/json",
				"content-length", strconv.Itoa(2000000)))
			if ir := r.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != typev3.StatusCode_Forbidden {
				t.Fatalf("%s: %v (want 403)", name, r)
			}
		})
	}

	m := newHarness(t, func(c *Config, _ *Options) { c.Managed = true })
	if v := m.eng.DecideHeaders(ctx, bigMCPPost(m)); v.Allow || v.Rule != whyUnavailable {
		t.Fatalf("managed closed auto: %+v (want refused body_inspection_unavailable)", v)
	}
}

// --- consolidated from gap0517_test.go ---

// decisionHeaderOf is the x-defenseclaw-decision value a headers response
// sets on the request, or "".
func decisionHeaderOf(r *extprocv3.ProcessingResponse) string {
	for _, h := range r.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
		if h.GetHeader().GetKey() == DecisionHeader {
			return string(h.GetHeader().GetRawValue())
		}
	}
	return ""
}

// TestGAP0517BodyModeAllowedCallCarriesTheDecisionToItsDestination pins
// what the docs say for substrate-1:GAP-0517: in body mode an allowed MCP
// call goes on with the request header x-defenseclaw-decision: allow set
// at its headers (with the body override), and its body answer lets it go
// on; the answer the agent reads is the server's own. A refused call is the
// 403 with x-defenseclaw-decision: block.
func TestGAP0517BodyModeAllowedCallCarriesTheDecisionToItsDestination(t *testing.T) {
	h := newHarness(t, nil)
	c := dial(t, h)
	s, cancel := open(t, c)
	body := mcpCall("read_notes")
	r := exchange(t, s, mcpHeaders(body))
	if r.GetModeOverride() == nil || decisionHeaderOf(r) != "allow" {
		cancel()
		t.Fatalf("allowed call headers: %v (want the body override and %s: allow)", r, DecisionHeader)
	}
	if r = exchange(t, s, bodyMsg(body)); r.GetRequestBody() == nil || r.GetImmediateResponse() != nil {
		cancel()
		t.Fatalf("allowed call body: %v (want it sent on)", r)
	}
	cancel()

	h.judge.block = true
	s, cancel = open(t, c)
	defer cancel()
	body = mcpCall("delete_everything")
	if r = exchange(t, s, mcpHeaders(body)); r.GetModeOverride() == nil {
		t.Fatalf("refused call headers: %v", r)
	}
	r = exchange(t, s, bodyMsg(body))
	ir := r.GetImmediateResponse()
	if ir == nil {
		t.Fatalf("refused call body: %v (want the 403)", r)
	}
	got := ""
	for _, hv := range ir.GetHeaders().GetSetHeaders() {
		if hv.GetHeader().GetKey() == DecisionHeader {
			got = string(hv.GetHeader().GetRawValue())
		}
	}
	if got != "block" {
		t.Fatalf("refusal %s = %q, want block", DecisionHeader, got)
	}
}

// --- consolidated from gap0581_callout_test.go ---

// GAP-0581: the telemetry relay keeps an egress record without a UID by the
// atespace and actor name it carries. This is what the callout writes for
// the refusals that have no UID: a deleted actor (refused before the UID is
// set), a registration lookup outage with nothing cached, and an actor
// DefenseClaw never registered. The atespace and name are the request's
// actor, which comes from the egress gateway's verified SPIFFE ID
// (actorFromAttributes), never from the actor's own headers.
func TestGAP0581CalloutRefusalsWithoutUIDNameTheActor(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, h *harness, r *Request, category string) {
		t.Helper()
		v := h.eng.DecideHeaders(ctx, r)
		if v.Allow || v.Category != category {
			t.Fatalf("got %+v, want a %s refusal", v, category)
		}
		h.eng.Finish(r, v)
		h.events.mu.Lock()
		defer h.events.mu.Unlock()
		if len(h.events.events) == 0 {
			t.Fatal("no event")
		}
		ev := h.events.events[len(h.events.events)-1]
		if ev.Decision != "block" || ev.Actor == "" || ev.Atespace != r.Actor.Atespace || ev.Actor != r.Actor.Name || ev.ActorUID != "" {
			t.Fatalf("event %+v: want a block naming %s/%s with no UID", ev, r.Actor.Atespace, r.Actor.Name)
		}
	}
	t.Run("deleted actor", func(t *testing.T) {
		h := newHarness(t, nil)
		h.uids.live = false
		check(t, h, req("eng-web", "GET", "example.com", "/"), CategoryActorNotLive)
	})
	t.Run("lookup outage", func(t *testing.T) {
		h, _ := outageHarness(t, false)
		leaderDown(h)
		check(t, h, req("eng-web", "GET", "example.com", "/"), CategoryChainUnchecked)
	})
	t.Run("unregistered actor", func(t *testing.T) {
		h := newHarness(t, nil)
		h.uids.uid = ""
		check(t, h, req("other", "GET", "pastebin.com", "/"), "paste_site")
	})
}

// --- consolidated from gap0601_test.go ---

func postBody(atespace, host string) *Request {
	r := req(atespace, "POST", host, "/collect", "content-type", "application/octet-stream")
	r.EndOfStream, r.ContentLength = false, 42
	return r
}

func wantSendRefused(t *testing.T, name string, v Verdict, why string) {
	t.Helper()
	if v.Allow || v.Category != CategoryChainUnchecked || v.Rule != why || !v.Retryable ||
		!strings.Contains(v.Reason, "carry data out") || len(v.Reason) > 320 {
		t.Fatalf("%s: want refused chain_unchecked/%s, retryable: %+v", name, why, v)
	}
}

func TestAttendedSendRefusedWhileTheLeaderIsDownGAP0601(t *testing.T) {
	ctx := context.Background()
	h, clock := outageHarness(t, false)
	// Lookup up, chain down: the registration is cached.
	if v := h.eng.DecideHeaders(ctx, req("eng-web", "GET", "example.com", "/")); !v.Allow {
		t.Fatalf("lookup up, chain down: attended GET refused: %+v", v)
	}
	leaderDown(h)
	*clock = clock.Add(5 * time.Minute)

	v := h.eng.DecideHeaders(ctx, postBody("eng-web", "example.com"))
	wantSendRefused(t, "leader down, POST with a body", v, uncheckedLookup)
	if !strings.Contains(v.Reason, "leader") {
		t.Fatalf("reason does not name the outage: %q", v.Reason)
	}

	for name, r := range map[string]*Request{
		"PUT, no body":           req("eng-web", "PUT", "example.com", "/x"),
		"DELETE, no body":        req("eng-web", "DELETE", "example.com", "/x"),
		"PATCH, no body":         req("eng-web", "PATCH", "example.com", "/x"),
		"GET with a body":        func() *Request { r := req("eng-web", "GET", "example.com", "/"); r.EndOfStream = false; return r }(),
		"GET overridden to POST": req("eng-web", "GET", "example.com", "/", "x-http-method-override", "POST"),
		"GET ?_method=PUT":       req("eng-web", "GET", "example.com", "/x?_method=put"),
		"lower-case post":        req("eng-web", "post", "example.com", "/x"),
	} {
		wantSendRefused(t, name, h.eng.DecideHeaders(ctx, r), uncheckedLookup)
	}

	// Control: GET and HEAD keep the documented alert.
	for _, m := range []string{"GET", "HEAD"} {
		v := h.eng.DecideHeaders(ctx, req("eng-web", m, "example.com", "/"))
		if !v.Allow || !v.Alert || !slices.Contains(v.Findings, "chain_unchecked:"+uncheckedLookup) {
			t.Fatalf("leader down, %s: want allowed with an alert: %+v", m, v)
		}
	}
}

// A chain check that errs or times out with the registration lookup up
// (a leader that answers lookups from cache, a slow leader) is the same
// missing check: a send is refused, in every mode, explicit open included.
func TestSendRefusedOnEveryUncheckedReasonGAP0601(t *testing.T) {
	ctx := context.Background()
	const budget = 200 * time.Millisecond
	checkers := map[string]ChainChecker{
		uncheckedError:    fakeChecker{err: errors.New("leader down")},
		uncheckedTimeout:  fakeChecker{delay: 2 * budget},
		uncheckedInternal: panicChecker{},
	}
	for why, chk := range checkers {
		for _, mode := range []string{"", FailureOpen} {
			t.Run(why+"/"+mode, func(t *testing.T) {
				h := newHarness(t, func(c *Config, o *Options) {
					o.ChainChecker = chk
					c.Chain.CheckBudget = budget
					if mode != "" {
						c.Chain.FailureMode = mode
					}
				})
				wantSendRefused(t, "POST", h.eng.DecideHeaders(ctx, postBody("eng-web", "example.com")), why)
				if v := h.eng.DecideHeaders(ctx, req("eng-web", "GET", "example.com", "/")); !v.Allow || !v.Alert {
					t.Fatalf("GET: want allowed with an alert: %+v", v)
				}
			})
		}
	}
}

// Leader up: a hit refuses the send as chain_egress (the laptop verdict),
// a clear check allows it, and an unregistered actor (no window) is not
// refused for a send.
func TestSendWithTheLeaderUpGAP0601(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(_ *Config, o *Options) {
		o.ChainChecker = fakeChecker{v: ChainVerdict{Deny: true, Rule: "secret_read_then_egress"}}
	})
	if v := h.eng.DecideHeaders(ctx, postBody("eng-web", "example.com")); v.Allow || v.Category != CategoryChainEgress {
		t.Fatalf("leader up, chain hit: want chain_egress: %+v", v)
	}
	h = newHarness(t, func(_ *Config, o *Options) { o.ChainChecker = fakeChecker{} })
	if v := h.eng.DecideHeaders(ctx, postBody("eng-web", "example.com")); !v.Allow || v.Category == CategoryChainUnchecked {
		t.Fatalf("leader up, chain clear: want allowed: %+v", v)
	}
	h = newHarness(t, func(_ *Config, o *Options) { o.ChainChecker = fakeChecker{} })
	h.uids.uid = ""
	if v := h.eng.DecideHeaders(ctx, postBody("eng-web", "example.com")); !v.Allow ||
		!slices.Contains(v.Findings, "chain_unchecked:"+uncheckedUnregistered) {
		t.Fatalf("unregistered actor: want allowed with an alert: %+v", v)
	}
}

// Unattended and closed keep their refusal and its text for every request.
func TestUnattendedAndClosedUnchangedGAP0601(t *testing.T) {
	ctx := context.Background()
	h, _ := outageHarness(t, true)
	for _, r := range []*Request{req("eng-web", "GET", "example.com", "/"), postBody("eng-web", "example.com")} {
		v := h.eng.DecideHeaders(ctx, r)
		if v.Allow || v.Category != CategoryChainUnchecked || !strings.Contains(v.Reason, "refuses unchecked egress") {
			t.Fatalf("unattended %s: %+v", r.Method, v)
		}
	}
	h = newHarness(t, func(c *Config, o *Options) {
		o.ChainChecker = fakeChecker{err: errors.New("leader down")}
		c.Chain.FailureMode = FailureClosed
	})
	for _, r := range []*Request{req("eng-web", "GET", "example.com", "/"), postBody("eng-web", "example.com")} {
		if v := h.eng.DecideHeaders(ctx, r); v.Allow || !strings.Contains(v.Reason, "refuses unchecked egress") {
			t.Fatalf("closed %s: %+v", r.Method, v)
		}
	}
}

// --- consolidated from gap0635_flood_test.go ---

// TestGAP0635FloodFromOneActorIsRefused is substrate-1:GAP-0635 with the
// shipped default: 1,000 requests of one actor in the same instant to an
// allowed host are not all forwarded (the default budget is 200 a second,
// burst 400), and the refusals say rate_limited.
func TestGAP0635FloodFromOneActorIsRefused(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newHarness(t, func(_ *Config, o *Options) { o.Now = func() time.Time { return now } })
	allowed, limited := 0, 0
	for range 1000 {
		v := h.eng.DecideHeaders(context.Background(), req("other", "GET", "example.com", "/"))
		switch {
		case v.Allow:
			allowed++
		case v.Category == "rate_limited":
			limited++
		}
	}
	if allowed != 400 || limited != 600 {
		t.Fatalf("%d allowed, %d rate_limited of 1000 (want 400, 600)", allowed, limited)
	}
}

// --- consolidated from gap0635_test.go ---

// TestGAP0635CalloutLimitsEachActorsRate is substrate-1:GAP-0635: one actor
// past its burst (twice rate_limits.per_actor_rps) is refused with 429 and
// Retry-After, category rate_limited; another actor of the same atespace,
// and the same actor a second later, still get through; requests to the
// DefenseClaw actor listener are not charged.
func TestGAP0635CalloutLimitsEachActorsRate(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newHarness(t, func(c *Config, o *Options) {
		c.RateLimits.PerActorRPS = 5
		c.DefenseClawHosts = append(c.DefenseClawHosts, "gw.dc.svc.cluster.local")
		o.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	get := func(name, host string) Verdict {
		r := req("other", "GET", host, "/")
		r.Actor.Name = name
		return h.eng.DecideHeaders(ctx, r)
	}
	for i := range 10 {
		if v := get("a1", "example.com"); !v.Allow {
			t.Fatalf("request %d within the burst: %+v", i+1, v)
		}
	}
	for range 5 {
		if v := get("a1", "gw.dc.svc.cluster.local"); !v.Allow || !v.OwnHost {
			t.Fatalf("own host: %+v", v)
		}
	}
	v := get("a1", "example.com")
	if v.Allow || !v.TooMany || v.Category != CategoryRateLimited || v.Rule != "rate_limits.per_actor_rps" {
		t.Fatalf("past the burst: %+v (want a rate_limited refusal)", v)
	}
	resp := h.eng.immediate(req("other", "GET", "example.com", "/"), v).GetImmediateResponse()
	retry := false
	for _, hv := range resp.GetHeaders().GetSetHeaders() {
		retry = retry || (hv.GetHeader().GetKey() == "retry-after" && string(hv.GetHeader().GetRawValue()) == "1")
	}
	if resp.GetStatus().GetCode() != typev3.StatusCode_TooManyRequests || !retry ||
		!strings.Contains(string(resp.GetBody()), `"category":"rate_limited"`) {
		t.Fatalf("refusal: %v", resp)
	}
	if v := get("a2", "example.com"); !v.Allow {
		t.Fatalf("another actor of the atespace: %+v", v)
	}
	now = now.Add(time.Second)
	if v := get("a1", "example.com"); !v.Allow {
		t.Fatalf("a second later: %+v", v)
	}
}

// TestGAP0635RateLimitsConfig: 0 is the default, a negative or huge rate is
// refused, and the key parses from the callout file.
func TestGAP0635RateLimitsConfig(t *testing.T) {
	c, err := ParseConfig([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.RateLimits.PerActorRPS != DefaultEgressPerActorRPS {
		t.Fatalf("default per_actor_rps %v", c.RateLimits.PerActorRPS)
	}
	c, err = ParseConfig([]byte(testConfig + "\nrate_limits:\n  per_actor_rps: 50\n"))
	if err != nil || c.RateLimits.PerActorRPS != 50 {
		t.Fatalf("per_actor_rps 50: %v %+v", err, c.RateLimits)
	}
	for _, bad := range []string{"-1", "2000000"} {
		if _, err := ParseConfig([]byte(testConfig + "\nrate_limits:\n  per_actor_rps: " + bad + "\n")); err == nil {
			t.Fatalf("per_actor_rps %s accepted", bad)
		}
	}
}

// --- consolidated from gap1073_pushgrant_test.go ---

// storeGrants checks pushes against a real leader grant store.
type storeGrants struct {
	s   *pushgrant.Store
	err error
}

func (g *storeGrants) CheckPush(ctx context.Context, atespace, actor, host, repo string, push bool) (bool, bool, string, error) {
	if g.err != nil {
		return false, false, "", g.err
	}
	a, err := g.s.Check(ctx, pushgrant.CheckRequest{Atespace: atespace, Actor: actor, Host: host, Repo: repo, Push: push})
	return a.Active, a.Match, a.Granted, err
}

func gitReq(name, method, host, path string) *Request {
	r := req("other", method, host, path)
	r.Actor.Name = name
	if method == "POST" {
		r.EndOfStream = false
		r.ContentType = "application/x-git-receive-pack-request"
	}
	return r
}

// TestGAP1073PushGrantHoldsThePushToTheApprovedRepo: while pull
// --push-branch holds a grant for git.example.test/team/app, egress refuses
// a git push of that actor to any other repository or host (a push the agent
// redirected inside the actor), lets the approved one and every fetch
// through, and leaves other actors alone. Closed, nothing changes.
func TestGAP1073PushGrantHoldsThePushToTheApprovedRepo(t *testing.T) {
	ctx := context.Background()
	grants := &storeGrants{s: pushgrant.NewStore()}
	h := newHarness(t, func(_ *Config, o *Options) { o.PushGrants = grants })
	g, err := grants.s.Open(ctx, pushgrant.OpenRequest{Atespace: "other", Actor: "a1", UID: "uid-1",
		Host: "git.example.test", Repo: "team/app", Ref: "refs/heads/agent/x"})
	if err != nil {
		t.Fatal(err)
	}
	const rp = "?service=git-receive-pack"
	cases := []struct {
		name, actor, method, host, path string
		allow                           bool
	}{
		{"approved refs", "a1", "GET", "git.example.test", "/team/app.git/info/refs" + rp, true},
		{"approved push", "a1", "POST", "git.example.test", "/team/app.git/git-receive-pack", true},
		{"approved no .git", "a1", "GET", "git.example.test", "/team/app/info/refs" + rp, true},
		{"approved other case", "a1", "GET", "git.example.test", "/Team/App.git/info/refs" + rp, true},
		{"approved escaped", "a1", "POST", "git.example.test", "/team/%61pp.git/git-receive-pack", true},
		{"other repo refs", "a1", "GET", "git.example.test", "/team/other.git/info/refs" + rp, false},
		{"other repo push", "a1", "POST", "git.example.test", "/team/other.git/git-receive-pack", false},
		{"other repo service case", "a1", "GET", "git.example.test", "/team/other.git/info/refs?service=GIT-RECEIVE-PACK", false},
		{"other repo push case", "a1", "POST", "git.example.test", "/team/other.git/GIT-RECEIVE-PACK", false},
		{"other host push", "a1", "POST", "git2.example.test", "/team/app.git/git-receive-pack", false},
		{"dot segments", "a1", "POST", "git.example.test", "/team/app.git/../other.git/git-receive-pack", false},
		{"fetch refs elsewhere", "a1", "GET", "git.example.test", "/team/other.git/info/refs?service=git-upload-pack", true},
		{"fetch elsewhere", "a1", "POST", "git.example.test", "/team/other.git/git-upload-pack", true},
		{"other actor push", "a2", "POST", "git.example.test", "/team/other.git/git-receive-pack", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := h.eng.DecideHeaders(ctx, gitReq(c.actor, c.method, c.host, c.path))
			if v.Allow != c.allow {
				t.Fatalf("allow = %v (%s: %s), want %v", v.Allow, v.Category, v.Reason, c.allow)
			}
			if !c.allow && v.Category != CategoryPushRedirect {
				t.Fatalf("category %q, want %s", v.Category, CategoryPushRedirect)
			}
		})
	}
	closed, _ := grants.s.Close(ctx, pushgrant.CloseRequest{Atespace: "other", Actor: "a1", ID: g.ID})
	if !closed.Found || closed.Pushes < 2 {
		t.Fatalf("close: %+v, want found with the 2 approved pushes counted", closed)
	}
	if v := h.eng.DecideHeaders(ctx, gitReq("a1", "POST", "git.example.test", "/team/other.git/git-receive-pack")); !v.Allow {
		t.Fatalf("after close: %s %s, want the push decided as before", v.Category, v.Reason)
	}
}

// TestGAP1073PushGrantCheckOutage: a grant check with no answer refuses the
// receive-pack POST (retryable) and lets the info/refs GET through with an
// alert; a callout with no grant checker decides pushes as before.
func TestGAP1073PushGrantCheckOutage(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(_ *Config, o *Options) { o.PushGrants = &storeGrants{err: errors.New("leader down")} })
	v := h.eng.DecideHeaders(ctx, gitReq("a1", "POST", "git.example.test", "/team/app.git/git-receive-pack"))
	if v.Allow || v.Category != CategoryPushUnchecked || !v.Retryable {
		t.Fatalf("POST on outage: allow=%v %s retry=%v", v.Allow, v.Category, v.Retryable)
	}
	v = h.eng.DecideHeaders(ctx, gitReq("a1", "GET", "git.example.test", "/team/app.git/info/refs?service=git-receive-pack"))
	if !v.Allow || !v.Alert || !slices.Contains(v.Findings, "push_grant_unchecked") {
		t.Fatalf("GET on outage: allow=%v alert=%v %v", v.Allow, v.Alert, v.Findings)
	}
	if v := h.eng.DecideHeaders(ctx, gitReq("a1", "GET", "git.example.test", "/team/app.git/info/refs?service=git-upload-pack")); !v.Allow || slices.Contains(v.Findings, "push_grant_unchecked") {
		t.Fatalf("fetch on outage checked the grant: %v %v", v.Allow, v.Findings)
	}
	plain := newHarness(t, nil)
	if v := plain.eng.DecideHeaders(ctx, gitReq("a1", "POST", "git.example.test", "/team/other.git/git-receive-pack")); !v.Allow {
		t.Fatalf("no checker: %s %s", v.Category, v.Reason)
	}
}

// --- consolidated from r5_gap0046_test.go ---

// Laravel turns a JSON body into the request bag (Request::createFromBase:
// isJson() -> $request->request = $request->json()), and Symfony's
// getMethod() reads _method from that bag for a POST (Laravel's Kernel
// enables the parameter override on every request). Express method-override
// documents a getter on req.body, which express.json() fills. So a JSON
// POST {"_method":"DELETE"} runs DELETE on those servers.
func TestR5JSONBodyMethodOverride(t *testing.T) {
	ctx := context.Background()
	for _, ct := range []string{"application/json", "application/vnd.api+json", "application/json; charset=utf-8"} {
		for _, mode := range []string{"", "open"} {
			h := newHarness(t, func(cfg *Config, _ *Options) {
				cfg.Profiles[0].URLRules = []URLRuleCfg{{Name: "no-delete", Hosts: []string{"api.github.com"}, Methods: []string{"DELETE"}, Action: "deny"}}
				if mode != "" {
					cfg.FailureMode = mode
				}
			})
			h.eng.body.arrived()
			body := []byte(`{"_method":"DELETE","title":"x"}`)
			r := req("eng-web", "POST", "api.github.com", "/repos/acme/web")
			r.Headers = append(r.Headers, Header{"content-type", ct})
			r.ContentType = ct
			r.EndOfStream = false
			r.ContentLength = int64(len(body))
			v := h.eng.DecideHeaders(ctx, r)
			if v.Allow && v.WantBody {
				v = h.eng.DecideBody(ctx, r, v, body)
			}
			if v.Allow && !v.Alert {
				t.Errorf("%s (mode %q): a JSON _method=DELETE POST is allowed with no alert under a DELETE deny", ct, mode)
			}
		}
	}
}

// --- consolidated from secret_injected_gap0452_test.go ---

// GAP-0452: Substrate's egress swaps a bound secret in after the callout
// ran, so nothing recorded its use. The callout now writes one
// log.secret.injected event per bound secret on an allowed request to a
// bound host: the secret's name, the host and the actor, never a value,
// prefix or placeholder; none for an unbound host, a blocked request or a
// profile the secret is not rendered for.
func TestCalloutRecordsAnInjectedSecretGAP0452(t *testing.T) {
	h := newHarness(t, func(c *Config, _ *Options) {
		c.Secrets = append(c.Secrets, SecretBinding{Name: "eng-only", Hosts: []string{"api.github.com"}, Header: "X-Eng-Key", Profiles: []string{"eng*"}})
	})
	ctx := context.Background()
	injected := func(r *Request) []Event {
		h.events.mu.Lock()
		h.events.events = nil
		h.events.mu.Unlock()
		h.eng.Finish(r, h.eng.DecideHeaders(ctx, r))
		h.events.mu.Lock()
		defer h.events.mu.Unlock()
		var out []Event
		for _, ev := range h.events.events {
			if ev.Event == EventSecretInjected {
				out = append(out, ev)
			}
		}
		return out
	}

	got := injected(req("eng-web", "GET", "api.github.com", "/user", "Authorization", "Bearer DC_SECRET_GITHUB"))
	names := map[string]bool{}
	for _, ev := range got {
		names[ev.Secret] = true
		if ev.Host != "api.github.com" || ev.Atespace != "eng-web" || ev.Actor != "a1" || ev.Decision != "inject" || ev.Profile != "eng" {
			t.Errorf("event %+v", ev)
		}
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), "DC_SECRET_GITHUB") || strings.Contains(string(b), "Bearer") {
			t.Errorf("the event carries the placeholder or a value: %s", b)
		}
	}
	if len(got) != 2 || !names["github-push"] || !names["eng-only"] {
		t.Fatalf("injected events %+v, want github-push and eng-only", got)
	}
	// Another profile: only the secret rendered for every profile.
	if got := injected(req("other", "GET", "github.com", "/")); len(got) != 1 || got[0].Secret != "github-push" {
		t.Errorf("profile base: %+v", got)
	}
	// An unbound host and a blocked request inject nothing.
	if got := injected(req("eng-web", "GET", "example.com", "/")); len(got) != 0 {
		t.Errorf("unbound host: %+v", got)
	}
	if got := injected(req("eng-web", "DELETE", "api.github.com", "/repos/acme/x")); len(got) != 0 {
		t.Errorf("blocked request: %+v", got)
	}
}

type personUIDs struct{}

func (personUIDs) ResolveActor(context.Context, string, string) (ActorRecord, bool, error) {
	return ActorRecord{UID: "uid-1", Profile: "eng", Person: "https://idp.example#eng1", Principal: "eng1@example.com"}, true, nil
}

// GAP-0513: log.secret.injected also names the person the actor is
// registered to, so a use of a managed secret is attributable.
func TestInjectedSecretNamesThePersonGAP0513(t *testing.T) {
	h := newHarness(t, func(_ *Config, o *Options) { o.UIDs = personUIDs{} })
	r := req("eng-web", "GET", "api.github.com", "/user", "Authorization", "Bearer DC_SECRET_GITHUB")
	h.eng.Finish(r, h.eng.DecideHeaders(context.Background(), r))
	h.events.mu.Lock()
	defer h.events.mu.Unlock()
	found := false
	for _, ev := range h.events.events {
		if ev.Event == EventSecretInjected {
			found = true
			if ev.Person != "https://idp.example#eng1" || ev.Principal != "eng1@example.com" {
				t.Errorf("event %+v does not name the person", ev)
			}
		}
	}
	if !found {
		t.Fatal("no log.secret.injected event")
	}
}
