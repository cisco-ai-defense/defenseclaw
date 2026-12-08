// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/modelusage"
	"github.com/defenseclaw/defenseclaw/internal/routing/engine"
	"github.com/defenseclaw/defenseclaw/internal/routingadmin"
)

// --- consolidated from sidecar_observability_v8_gap0272_test.go ---

// gap0272ClusterDNS answers every name with one Service ClusterIP, as the
// cluster DNS of the Substrate gateway pod does.
type gap0272ClusterDNS struct{}

func (gap0272ClusterDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("10.96.12.34")}}, nil
}

// GAP-0272: the Substrate gateway with an otlp destination on an in-cluster
// collector Service, which config validate accepts, crashed on start with
// only "observability v8 bootstrap failed: runtime_unavailable". It starts.
func TestGAP0272SubstrateGatewayStartsWithAnInClusterOTLPDestination(t *testing.T) {
	for name, safety := range map[string]string{
		"default":                "",
		"allow_private_networks": "      network_safety:\n        allow_private_networks: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newSidecarV8BootstrapFixture(t, 8, "")
			fixture.sidecar.observabilityV8Resolver = gap0272ClusterDNS{}
			raw := []byte(fmt.Sprintf(
				"config_version: 8\ndata_dir: %q\nobservability:\n  destinations:\n    - name: smk-otlp\n      kind: otlp\n"+
					"      endpoint: http://opentelemetry-collector.otel-system.svc:4318\n      protocol: http/protobuf\n"+
					"      tls:\n        insecure: true\n%s",
				fixture.dataDir, safety,
			))
			bound, err := fixture.sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw)
			if err != nil || !bound {
				t.Fatalf("bootstrap bound=%t error=%v", bound, err)
			}
		})
	}
}

// gap0272PanickingDNS fails only at start: config validate never resolves.
type gap0272PanickingDNS struct{}

func (gap0272PanickingDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	panic("resolver failure")
}

// A destination that does refuse the start names itself and the cause in
// the bootstrap error, without its endpoint. (A missing secret or CA is
// refused earlier, by the config load that config validate also runs.)
func TestGAP0272BootstrapErrorNamesTheDestinationAndTheCause(t *testing.T) {
	fixture := newSidecarV8BootstrapFixture(t, 8, "")
	fixture.sidecar.observabilityV8Resolver = gap0272PanickingDNS{}
	raw := []byte(fmt.Sprintf(
		"config_version: 8\ndata_dir: %q\nobservability:\n  destinations:\n    - name: smk-otlp\n      kind: otlp\n"+
			"      endpoint: https://otlp.example.test:4318\n      protocol: http/protobuf\n",
		fixture.dataDir,
	))
	bound, err := fixture.sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw)
	if err == nil || bound {
		t.Fatalf("a failed exporter must refuse the start: bound=%t error=%v", bound, err)
	}
	message := err.Error()
	if !strings.HasPrefix(message, `sidecar observability v8 bootstrap failed: runtime_unavailable: destination "smk-otlp": `) ||
		strings.Contains(message, "example.test") {
		t.Fatalf("bootstrap error %q", message)
	}
}

// --- consolidated from stream_block_usage_gap1119_test.go ---

const gap1119Model = "claude-haiku-4-5-20251001"

// gap1119Budgets starts the routing admin runtime with managed actor and
// batch deny budgets and returns the first call of the actor (allowed).
func gap1119Budgets(t *testing.T) (*routingadmin.Policy, *routingadmin.Ledger, routingadmin.Request, routingadmin.Verdict) {
	t.Helper()
	now := time.Now()
	isolatedRoutingAdminRuntimeAt(t, now)
	budgets := actorDenyBudgets()
	policy := routingadmin.Compile(nil, budgets, true)
	cfg := &config.Config{}
	cfg.Routing.Admin = &config.RoutingAdminConfig{Budgets: budgets}
	if routingAdminRuntime.For(cfg) == nil {
		t.Fatal("evaluator")
	}
	ledger := routingAdminRuntime.Ledger()
	ledger.ApplyRemote(policy.BudgetIDs(), nil, now)
	call := routingadmin.Request{Connector: "claudecode", Actor: &engine.Actor{Key: "substrate:eng-web/a1", Atespace: "eng-web", BatchID: "run-7"}}
	first := policy.Evaluate(call, ledger, now)
	if first.Deny != nil || len(first.ChargeKeys) != len(budgets) {
		t.Fatalf("first call must be allowed and charge actor and batch: %+v", first)
	}
	return policy, ledger, call, first
}

func gap1119Facts(family modelusage.APIFamily, provider, model string, keys []string) modelusage.CallFacts {
	return modelusage.CallFacts{
		Listener: engine.ListenerGuardrail, Connector: "claudecode", APIFamily: family,
		CallRole: modelusage.RoleAgent, Streaming: true,
		RequestedProvider: provider, RequestedModel: model, SelectedProvider: provider, SelectedModel: model,
		ChargeKeys: keys,
	}
}

// A refused tool call after reply text went out ends the Anthropic stream
// with the block tail; the provider's message_delta never reached the agent.
func TestPassthroughBlockMidStreamIsUnknownCost(t *testing.T) {
	covAllowPrivate(t)
	policy, ledger, call, first := gap1119Budgets(t)
	ch := installPricedUsageEngine(t)
	text, _ := json.Marshal(gap1206Text)
	name, _ := json.Marshal(covBlockedTool)
	up := gap1206Upstream(t, "text/event-stream",
		gap1206SSE(`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"`+gap1119Model+`","content":[],"usage":{"input_tokens":1000,"output_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+string(text)+`}}`,
			`{"type":"content_block_stop","index":0}`),
		gap1206SSE(`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu_1","name":`+string(name)+`,"input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"note\":\"x\"}"}}`,
			`{"type":"content_block_stop","index":1}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":400}}`,
			`{"type":"message_stop"}`))
	proxy := covProxy(t, up, "anthropic", &covInspector{})
	gap1206SendFirst(t, proxy)

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"`+gap1119Model+`","stream":true}`))
	hreq, err := http.NewRequestWithContext(req.Context(), http.MethodPost, up.srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := httptest.NewRecorder()
	w, finish := beginUsage(req.Context(), out, gap1119Facts(modelusage.FamilyMessages, "anthropic", gap1119Model, first.ChargeKeys))
	func() {
		defer finish(nil) // as handlePassthrough does
		(&passthroughStream{
			p: proxy, w: w, r: req, resp: resp, mode: "action", label: "t", provider: "anthropic",
			path: "/v1/messages", model: gap1119Model, telemetry: ChatRequest{Model: gap1119Model},
		}).run()
	}()
	rec := nextUsage(t, ch)
	body := out.Body.String()
	if strings.Contains(body, covBlockedTool) || !strings.Contains(body, "message_stop") {
		t.Fatalf("precondition: the refused call ends the stream with the block tail:\n%.600s", body)
	}
	if rec.Outcome != "cancelled" || rec.ErrorType != "blocked" {
		t.Fatalf("a stream the gateway ended is a cancelled, blocked call: outcome %q error %q usage %+v", rec.Outcome, rec.ErrorType, rec.Usage)
	}
	if next := policy.Evaluate(call, ledger, time.Now()); next.Deny == nil || next.Deny.Code != "budget_cost_unknown:agent" {
		t.Fatalf("next call of the actor after a block before the final usage: %+v", next)
	}
}

// gap1119ChatProvider streams text with the block marker, then either waits
// for the cut (cut) or ends with the provider's usage, ignoring the cut.
type gap1119ChatProvider struct {
	mockProvider
	cut bool
}

func (p *gap1119ChatProvider) ChatCompletionStream(ctx context.Context, _ *ChatRequest, cb func(StreamChunk)) (*ChatUsage, error) {
	for _, part := range []string{"working on it. ", strings.Repeat(covMarker+" reading the files. ", 80)} {
		cb(StreamChunk{ID: "c1", Object: "chat.completion.chunk", Model: "gpt-5-mini",
			Choices: []ChatChoice{{Index: 0, Delta: &ChatMessage{Role: "assistant", Content: part}}}})
	}
	if p.cut {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return nil, nil
		}
	}
	return &ChatUsage{PromptTokens: 1000, CompletionTokens: 400, TotalTokens: 1400}, nil
}

// The translated chat path: a mid-stream block cuts the provider call before
// its usage, so the call is of unknown cost; a block after the provider
// returned its usage keeps the known cost.
func TestTranslatedChatBlockMidStreamIsUnknownCost(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cut     bool
		unknown bool
	}{{"cut before usage", true, true}, {"usage returned", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			policy, ledger, call, first := gap1119Budgets(t)
			ch := installPricedUsageEngine(t)
			prov := &gap1119ChatProvider{cut: tc.cut}
			proxy := newTestProxy(t, prov, &covInspector{}, "action")
			gap1206SendFirst(t, proxy)
			chatReq := ChatRequest{Model: "gpt-5-mini", Stream: true, Messages: []ChatMessage{{Role: "user", Content: "hi"}}}
			httpReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
			out := httptest.NewRecorder()
			w, finish := beginUsage(httpReq.Context(), out, gap1119Facts(modelusage.FamilyChat, "openai", "gpt-5-mini", first.ChargeKeys))
			func() {
				defer finish(nil)
				traceResult := proxyV8DefaultResult(true)
				agentCtx, requestTrace := proxy.startProxyV8RequestTrace(httpReq.Context(), &chatReq, "", "")
				proxy.handleStreamingRequest(w, httpReq, &chatReq, "openai", "action", "", prov, agentCtx, "", nil, requestTrace, &traceResult)
				requestTrace.Finish(traceResult)
			}()
			rec := nextUsage(t, ch)
			if !strings.Contains(out.Body.String(), "chatcmpl-blocked") {
				t.Fatalf("precondition: the stream is blocked:\n%.600s", out.Body.String())
			}
			if rec.Outcome != "cancelled" || rec.ErrorType != "blocked" {
				t.Fatalf("a stream the gateway ended is a cancelled, blocked call: outcome %q error %q", rec.Outcome, rec.ErrorType)
			}
			next := policy.Evaluate(call, ledger, time.Now())
			switch {
			case tc.unknown && (next.Deny == nil || next.Deny.Code != "budget_cost_unknown:agent"):
				t.Fatalf("next call after a block before the provider's usage: %+v", next)
			case !tc.unknown && next.Deny != nil:
				t.Fatalf("next call after a block with the provider's usage (known cost): %+v", next.Deny)
			case !tc.unknown && (rec.Cost.ComputedUSD == nil || *rec.Cost.ComputedUSD <= 0):
				t.Fatalf("the provider's usage keeps its computed cost: %+v", rec.Cost)
			}
		})
	}
}

type gap1119NopRW struct{ h http.Header }

func (n gap1119NopRW) Header() http.Header { return n.h }

func (n gap1119NopRW) WriteHeader(int) {}

func (n gap1119NopRW) Write(b []byte) (int, error) { return len(b), nil }

// Allocation pin of the /llm stream path: the usage writer's Write takes no
// allocation of its own, before and after the gateway ends the stream.
func TestUsageWriterWriteAllocs(t *testing.T) {
	uw := &usageResponseWriter{ResponseWriter: gap1119NopRW{h: http.Header{}}, call: modelusage.Noop.Begin(context.Background(), modelusage.CallFacts{}), streaming: true}
	b := []byte(cutStreamStart)
	if a := testing.AllocsPerRun(1000, func() { _, _ = uw.Write(b) }); a != 0 {
		t.Fatalf("allocs per streamed write: %v", a)
	}
	usageStreamBlocked(uw)
	if a := testing.AllocsPerRun(1000, func() { _, _ = uw.Write(b) }); a != 0 {
		t.Fatalf("allocs per write after the block: %v", a)
	}
}

// --- consolidated from stream_secret_hold_gap1086_test.go ---

// gap1086Unknown is a stream whose events carry the text at a path no typed
// reader knows, and no other string.
var gap1086Unknown = streamTailFormat{
	name: "unknown-shape", provider: "anthropic", path: "/v1/messages", ctype: streamTailSSE,
	terminal: "data: {\"done\":true}\n\n",
	delta: func(text string) string {
		return "data: " + streamTailJSON(map[string]any{"seq": 1, "piece": map[string]any{"chunk": text}}) + "\n\n"
	},
}

// gap1086Text is the reply text a client reads from an unknown-shape stream.
func gap1086Text(out string) string {
	var sb strings.Builder
	for _, line := range strings.Split(out, "\n") {
		d, ok := strings.CutPrefix(strings.TrimSpace(line), "data: ")
		if !ok {
			continue
		}
		var ev struct {
			Piece struct {
				Chunk string `json:"chunk"`
			} `json:"piece"`
		}
		if json.Unmarshal([]byte(d), &ev) == nil {
			sb.WriteString(ev.Piece.Chunk)
		}
	}
	return sb.String()
}

// gap1086Watch notes whether a check read the whole secret, whitespace and
// all, and whether one flagged it.
type gap1086Watch struct {
	*gap0429Watch
	whole, flagged bool
}

func (w *gap1086Watch) saw(content string, v *ScanVerdict) *ScanVerdict {
	w.whole = w.whole || strings.Contains(content, w.secret)
	w.flagged = w.flagged || (v != nil && v.Action != "allow" && v.Severity != "NONE")
	return v
}

func (w *gap1086Watch) Inspect(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	return w.saw(content, w.gap0429Watch.Inspect(ctx, direction, content, messages, model, mode))
}

func (w *gap1086Watch) InspectMidStream(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	return w.saw(content, w.gap0429Watch.InspectMidStream(ctx, direction, content, messages, model, mode))
}

// TestGAP1086UnknownShapeStreamKeepsWhitespaceDeltas: two private keys and
// two tokens with spaces in them, in 1-byte and 7-byte deltas of an
// unknown-shape stream, in the default and strict packs. A check flags the
// secret, reads it whole (its newlines and spaces kept) unless it blocked on
// its first line, and no body byte reaches the client before the verdict.
func TestGAP1086UnknownShapeStreamKeepsWhitespaceDeltas(t *testing.T) {
	var secrets []gap0429Secret
	secrets = append(secrets, gap0429Keys(t)[:2]...)
	for _, tk := range gap0429Tokens(t) {
		if tk.name == "bearer" || tk.name == "aws-secret-key" {
			secrets = append(secrets, tk)
		}
	}
	path := gap0429Path{
		name: "passthrough/" + gap1086Unknown.name,
		run: func(t *testing.T, rec *httptest.ResponseRecorder, insp ContentInspector, pack string, pieces []string) {
			t.Helper()
			up, _ := streamTailUpstream(t, gap1086Unknown, pieces, 0, nil)
			gap0429Passthrough(t, gap1086Unknown, rec, insp, streamTailWithTier(streamTailRequest(t, gap1086Unknown, "", up.URL), pack, false))
		},
		text: gap1086Text,
	}
	for _, pack := range []string{"default", "strict"} {
		for _, s := range secrets {
			for _, size := range []int{1, 7} {
				name := fmt.Sprintf("%s/%s/%s/size=%d", path.name, pack, s.name, size)
				text := streamTailProse(200) + "\n" + s.text + "\n\nThat is a test fixture.\n"
				rec := httptest.NewRecorder()
				w := &gap1086Watch{gap0429Watch: &gap0429Watch{GuardrailInspector: retestInspector(), secret: s.text, rec: rec}}
				path.run(t, rec, w, pack, gap0429Pieces(text, size, nil))
				snap := w.snap
				if !w.seen {
					snap = rec.Body.String()
				}
				if !w.whole && !w.blocked {
					// A block before the whole key arrived read its header
					// line whole; any other run must read the secret whole.
					t.Errorf("%s: not blocked, and no check read the secret whole (its whitespace deltas were dropped)", name)
				}
				if !w.flagged {
					t.Errorf("%s: no check flagged the secret", name)
				}
				if n := gap0429Released(path.text(snap), s); n > 0 {
					t.Errorf("%s: %d of %d body bytes reached the client before the verdict", name, n, s.end-s.body)
				}
				if got := path.text(rec.Body.String()); !w.blocked && !strings.Contains(got, s.text[:s.body]) {
					t.Errorf("%s: not blocked, and the reply text read from the client has no secret prefix (%d bytes): not measured", name, len(got))
				}
			}
		}
	}
}

// --- consolidated from stream_secret_hold_gap1091_test.go ---

func gap1091Digits(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = byte('0' + k.Int64())
	}
	return string(b)
}

// gap1091Card is a Luhn-valid card number of n digits that starts with prefix.
func gap1091Card(t testing.TB, prefix string, n int) string {
	t.Helper()
	body := prefix + gap1091Digits(t, n-len(prefix)-1)
	sum := 0
	for i := len(body) - 1; i >= 0; i-- {
		d := int(body[i] - '0')
		if (len(body)-1-i)%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return body + string(rune('0'+(10-sum%10)%10))
}

// gap1091Group splits digits into groups of the sizes given, joined by sep.
func gap1091Group(digits, sep string, sizes ...int) string {
	var parts []string
	for _, n := range sizes {
		parts = append(parts, digits[:n])
		digits = digits[n:]
	}
	return strings.Join(parts, sep)
}

func gap1091Ranged(t testing.TB, lo, hi int64) int64 {
	t.Helper()
	k, err := rand.Int(rand.Reader, big.NewInt(hi-lo+1))
	if err != nil {
		t.Fatal(err)
	}
	return lo + k.Int64()
}

const gap1091Lead = "The number on file is "

func gap1091Value(name, v string) gap0429Secret {
	return gap0429Secret{name: name, class: "pii", text: gap1091Lead + v, body: len(gap1091Lead), end: len(gap1091Lead) + len(v)}
}

// gap1091Values are the card numbers and SSNs of the table.
func gap1091Values(t testing.TB) []gap0429Secret {
	t.Helper()
	mc := gap1091Card(t, fmt.Sprintf("5%d", gap1091Ranged(t, 1, 5)), 16)
	amex := gap1091Card(t, "37", 15)
	ssn := fmt.Sprintf("%03d-%02d-%04d", gap1091Ranged(t, 100, 665), gap1091Ranged(t, 10, 99), gap1091Ranged(t, 1000, 9999))
	return []gap0429Secret{
		gap1091Value("card-visa", gap1091Card(t, "4", 16)),
		gap1091Value("card-visa-spaced", gap1091Group(gap1091Card(t, "4", 16), " ", 4, 4, 4, 4)),
		gap1091Value("card-mc-dashed", gap1091Group(mc, "-", 4, 4, 4, 4)),
		gap1091Value("card-amex-spaced", gap1091Group(amex, " ", 4, 6, 5)),
		gap1091Value("card-discover", gap1091Card(t, "6011", 16)),
		gap1091Value("ssn", ssn),
	}
}

func gap1091Run(t *testing.T, paths []gap0429Path) {
	values := gap1091Values(t)
	type tally struct{ rows, blocked, leaking, maxBefore, sumBefore int }
	tallies := map[string]*tally{}
	dropped := 0
	for _, path := range paths {
		for _, pack := range gap0429Packs() {
			for _, size := range gap0429Sizes() {
				for _, v := range values {
					// Three offsets: inside a scan window, and with the /llm and
					// passthrough 500-byte scan boundary (after the 1024-byte
					// initial buffer) falling inside the number.
					for _, fill := range []int{1100, 1520 - v.body - 3, 2020 - v.body - 3} {
						row := gap0429Row{path: path, pack: pack, secret: v,
							shape: gap0429Shape{name: fmt.Sprintf("at%d", fill), pre: func(f string) string { return f }},
							size:  size, filler: fill, trailer: " is the value. The build passed on the second run.\n"}
						if gap0429IsWholeAgain(row) {
							dropped++
							continue
						}
						name := fmt.Sprintf("%s/%s/%s/at%d/size=%d", path.name, pack, v.name, fill, size)
						res := gap0429Serve(t, row)
						n := v.end - v.body
						key := fmt.Sprintf("%s/%s/%s", path.name, pack, v.name)
						tl := tallies[key]
						if tl == nil {
							tl = &tally{}
							tallies[key] = tl
						}
						tl.rows++
						tl.sumBefore += res.before
						if res.blocked {
							tl.blocked++
						}
						if res.before > 0 {
							tl.leaking++
							tl.maxBefore = max(tl.maxBefore, res.before)
							t.Errorf("%s: %d of %d value bytes reached the client before the verdict", name, res.before, n)
						}
						if res.blocked && res.final > 0 {
							t.Errorf("%s: blocked, but %d of %d value bytes reached the client", name, res.final, n)
						}
						if !res.blocked && !strings.Contains(res.text, v.text[:v.body]) {
							t.Errorf("%s: not blocked, and the reply text read from the client has no lead (%d bytes): not measured", name, len(res.text))
						}
					}
				}
			}
		}
	}
	t.Logf("GAP0429-TALLY gap1091 skipped %d rows of 4096-byte pieces whose reply text is at most 4096 bytes (the same pieces as their whole rows)", dropped)
	keys := make([]string, 0, len(tallies))
	for k := range tallies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		tl := tallies[k]
		t.Logf("GAP0429-TALLY gap1091 %s rows=%d blocked=%d rows_releasing=%d max_released=%d sum_released=%d", k, tl.rows, tl.blocked, tl.leaking, tl.maxBefore, tl.sumBefore)
	}
}

func TestGAP1091StreamedPIIHeldLLM(t *testing.T) {
	gap1091Run(t, gap0429Paths()[:1])
}

func TestGAP1091StreamedPIIHeldPassthrough(t *testing.T) {
	paths := gap0429Paths()
	gap1091Run(t, paths[1:len(paths)-1])
}

func TestGAP1091StreamedPIIHeldRawForward(t *testing.T) {
	paths := gap0429Paths()
	gap1091Run(t, paths[len(paths)-1:])
}

// TestGAP1091ResponsePIIDecisions records which PII kinds a whole reply
// blocks in each pack on the raw forward path (the scope of the hold), and
// requires the card numbers to be blocked in every pack. The SSN is held by
// the same open shape whether its pack blocks it or not.
func TestGAP1091ResponsePIIDecisions(t *testing.T) {
	path := gap0429Paths()[len(gap0429Paths())-1]
	kinds := gap1091Values(t)
	for _, extra := range []struct{ name, v string }{
		{"iban", "GB" + gap1091Digits(t, 2) + "WEST" + gap1091Digits(t, 14)},
		{"passport-us", "C" + gap1091Digits(t, 8)},
		{"nhs", gap1091Group(gap1091Digits(t, 10), " ", 3, 3, 4)},
		{"medical-record", "MRN: " + gap1091Digits(t, 8)},
		{"dob", "DOB: 04/12/1987"},
		{"us-phone", "(415) 555-" + gap1091Digits(t, 4)},
		{"ssn-labelled-nohyphen", fmt.Sprintf("SSN %03d%02d%04d", gap1091Ranged(t, 100, 665), gap1091Ranged(t, 10, 99), gap1091Ranged(t, 1000, 9999))},
	} {
		v := gap1091Value(extra.name, extra.v)
		v.class = "pii-other"
		kinds = append(kinds, v)
	}
	for _, pack := range []string{"default", "strict", "permissive"} {
		for _, v := range kinds {
			rec := httptest.NewRecorder()
			w := &gap0429Watch{GuardrailInspector: retestInspector(), secret: v.text, rec: rec}
			path.run(t, rec, w, pack, []string{retestFiller(400) + v.text + " is the value.\n"})
			t.Logf("GAP1091-DECISION pack=%s kind=%s class=%s blocked=%v", pack, v.name, v.class, w.blocked)
			if strings.HasPrefix(v.name, "card-") && !w.blocked {
				t.Errorf("%s/%s: a whole reply with it is not blocked", pack, v.name)
			}
		}
	}
}

// --- consolidated from stream_secret_hold_gap1306_test.go ---

// gap1306Half is the text of one held piece: two of them pass
// streamSecretMaxHeld, one does not.
const gap1306Half = 600 << 10

// gap1306Rows are a card number cut right where the hold passes its bound,
// and the same stream with a benign number there, in one tier: a piece that
// ends in an open digit run, then a piece that passes the bound and ends in
// the first digits of the card (or a port number), then the rest.
func gap1306Rows(t *testing.T, tier, pack string, managed bool) []gap1265Row {
	t.Helper()
	filler := retestFiller(gap1306Half)[:gap1306Half]
	card := gap1091Value("card-visa-spaced", gap1091Group(gap1091Card(t, "4", 16), " ", 4, 4, 4, 4))
	cut := card.body + 9 // "4xxx xxxx": a digit run still open
	first := filler + " took 42"
	return []gap1265Row{
		{name: "card-cut-at-held-bound", tier: tier, pack: pack, managed: managed, pieces: []string{
			first, " ms. " + filler + card.text[:cut], card.text[cut:] + " is the value. Done.\n",
		}, secret: card, wantBlocked: true},
		{name: "port-cut-at-held-bound", tier: tier, pack: pack, managed: managed, pieces: []string{
			first, " ms. " + filler + "The service listens on port 80", "80 and then it stopped.\n",
		}},
	}
}

// TestGAP1306HeldBoundKeepsTheOpenRun: in every tier, on the /llm,
// passthrough and raw forward routes, a card number whose first digits end
// the piece that passes streamSecretMaxHeld is held whole until its verdict
// (red before the fix: those digits went out with the whole hold). The cap
// hit takes the TRUNCATED verdict once per row (GAP-1767): a tier that
// blocks an unknown cuts the stream there with none of the card out; the
// others alert once, block the card once whole, and send the benign stream
// of the same shape whole.
func TestGAP1306HeldBoundKeepsTheOpenRun(t *testing.T) {
	paths := append(gap1265Paths(t), gap0429PathsNamed(t, "passthrough/"+gap0429OpenAIChat.name)...)
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			var rows []gap1265Row
			blocks := map[string]bool{}
			for _, tier := range streamTailTiers {
				if hookAnswerRaceBuild && !tier.blocks {
					continue
				}
				blocks[tier.name] = tier.blocks
				rows = append(rows, gap1306Rows(t, tier.name, tier.pack, tier.managed)...)
			}
			results, log := gap1265Serve(t, path, rows)
			alerts := 0
			for i, row := range rows {
				res := results[i]
				if !blocks[row.tier] {
					alerts++
					gap1265Check(t, path.name, row, res)
					continue
				}
				name := path.name + "/" + row.tier + "/" + row.name
				if row.secret.text != "" && (res.before > 0 || res.final > 0) {
					t.Errorf("%s: the tier blocks an unknown, but %d (before the verdict) / %d (at the end) value bytes reached the client", name, res.before, res.final)
				}
				if res.got == strings.Join(row.pieces, "") {
					t.Errorf("%s: the tier blocks an unknown, but the stream was not cut at the held bound", name)
				}
			}
			if n := strings.Count(log, "STREAM-TRUNCATED"); n != alerts {
				t.Errorf("%s: %d TRUNCATED alert(s) at the held bound, want %d (one per row of an alerting tier): %s", path.name, n, alerts, gap1265LogLine(log, "TRUNCATED"))
			}
		})
	}
}

// --- consolidated from stream_secret_hold_gap1767_test.go ---

// gap1767Filler is one piece of the other lane: a few of them pass
// streamSecretMaxHeld while the card's lane is quiet.
const gap1767Filler = 64 << 10

// gap1767Rows: a card number whose first digits end the only piece of its
// lane (choice 0) before the other lane (choice 1) streams more than
// streamSecretMaxHeld, then the rest of the card.
func gap1767Rows(t *testing.T, tier, pack string, managed bool) []gap1265Row {
	t.Helper()
	card := gap1091Value("card-visa-spaced", gap1091Group(gap1091Card(t, "4", 16), " ", 4, 4, 4, 4))
	cut := card.body + 9 // "4xxx xxxx": a digit run still open
	pieces := []string{"The code is " + card.text[:cut]}
	filler := retestFiller(gap1767Filler)[:gap1767Filler]
	for n := 0; n <= streamSecretMaxHeld; n += len(filler) {
		pieces = append(pieces, gap1265Choice1+filler)
	}
	pieces = append(pieces, card.text[cut:]+" is the value. Done.\n")
	return []gap1265Row{{name: "card-quiet-lane-over-held-bound", tier: tier, pack: pack, managed: managed,
		pieces: pieces, secret: card, wantBlocked: true}}
}

// TestGAP1767RunOverHeldBoundIsTruncated: in every tier, on the /llm, raw
// forward and passthrough (OpenAI chat) routes, a card number whose own
// held pieces pass streamSecretMaxHeld gets the bound's TRUNCATED verdict
// (red before the fix: no verdict, and its first digits went out in every
// tier): a tier that blocks an unknown cuts the stream at the bound with
// none of its bytes out; the others alert once and block the card once
// whole.
func TestGAP1767RunOverHeldBoundIsTruncated(t *testing.T) {
	for _, path := range gap0429PathsNamed(t, "llm", "raw-forward", "passthrough/"+gap0429OpenAIChat.name) {
		t.Run(path.name, func(t *testing.T) {
			var rows []gap1265Row
			blocks := map[string]bool{}
			for _, tier := range streamTailTiers {
				if hookAnswerRaceBuild && !tier.blocks {
					continue
				}
				blocks[tier.name] = tier.blocks
				rows = append(rows, gap1767Rows(t, tier.name, tier.pack, tier.managed)...)
			}
			results, log := gap1265Serve(t, path, rows)
			// The reason is redacted in the log, so the verdict is the
			// alert line of each tier that alerts on an unknown (and the
			// cut, below, of each one that blocks).
			alerts := 0
			for _, row := range rows {
				if !blocks[row.tier] {
					alerts++
				}
			}
			if n := strings.Count(log, "STREAM-TRUNCATED"); n != alerts {
				t.Errorf("%s: %d TRUNCATED alert(s) for a run over the held bound, want %d (one per alerting tier): %s", path.name, n, alerts, gap1265LogLine(log, "TRUNCATED"))
			}
			for i, row := range rows {
				res := results[i]
				name := path.name + "/" + row.tier + "/" + row.name
				n := row.secret.end - row.secret.body
				if !blocks[row.tier] && !res.blocked {
					t.Errorf("%s: the card is not blocked once whole", name)
				}
				if blocks[row.tier] && (res.before > 0 || res.final > 0) {
					t.Errorf("%s: the tier blocks an unknown, but %d (before the verdict) / %d (at the end) of %d value bytes reached the client", name, res.before, res.final, n)
				}
				if blocks[row.tier] && strings.Contains(res.got, "is the value. Done.") {
					t.Errorf("%s: the tier blocks an unknown, but the stream was not cut at the bound", name)
				}
			}
		})
	}
}

// gap1767Table is a reply of large pieces that each end in a number, so a
// digit run is open at every piece end and the hold passes
// streamSecretMaxHeld behind runs that the next piece closes (the GAP-1306
// path: the pieces before the run fit the bound). Few large pieces keep the
// raw forward, which checks the whole text at every frame, under the
// request deadline.
func gap1767Table() []string {
	filler := retestFiller(gap1767Filler)[:gap1767Filler]
	var pieces []string
	for i, n := 0, 0; n <= streamSecretMaxHeld+gap1767Filler; i++ {
		p := " " + filler + fmt.Sprintf(" row %d", 10+i)
		pieces = append(pieces, p)
		n += len(p)
	}
	return append(pieces, " Total done.\n")
}

// gap1767CheckTable is the GAP-1767 rule on a benign reply whose hold passes
// streamSecretMaxHeld behind open runs: one TRUNCATED alert per tier that
// alerts on an unknown, with the whole reply sent; each tier that blocks an
// unknown cuts the stream before its end.
func gap1767CheckTable(t *testing.T, label string, rows []gap1265Row, results []gap1265Result, log string, blocks map[string]bool) {
	t.Helper()
	alerts := 0
	for _, row := range rows {
		if !blocks[row.tier] {
			alerts++
		}
	}
	if n := strings.Count(log, "STREAM-TRUNCATED"); n != alerts {
		t.Errorf("%s: %d TRUNCATED alert(s) for a reply held over the bound, want %d (one per alerting tier): %s", label, n, alerts, gap1265LogLine(log, "TRUNCATED"))
	}
	for i, row := range rows {
		res := results[i]
		want := strings.Join(row.pieces, "")
		name := label + "/" + row.tier + "/" + row.name
		switch {
		case !blocks[row.tier] && (res.got != want || res.blocked):
			t.Errorf("%s: the tier alerts on an unknown, but the client got %d of %d bytes, blocked=%v", name, len(res.got), len(want), res.blocked)
		case blocks[row.tier] && res.got == want:
			t.Errorf("%s: the tier blocks an unknown, but the whole reply went out with no cut", name)
		}
	}
}

// TestGAP1767NumericTableOverHeldBoundIsTruncated: on the /llm, raw forward
// and passthrough (OpenAI chat, Anthropic) routes, a reply held over
// streamSecretMaxHeld behind open digit runs gets the bound's TRUNCATED
// verdict once (LEAD ruling 2026-11-26 21:00Z on GAP-1767 and GAP-1265). Red
// at f6e151801a: the pieces before the run went out with no verdict in every
// tier (GAP-1306), so the cap hit reached the call with no bounded.Truncated.
func TestGAP1767NumericTableOverHeldBoundIsTruncated(t *testing.T) {
	table := gap1767Table()
	for _, path := range gap0429PathsNamed(t, "llm", "raw-forward", "passthrough/"+gap0429OpenAIChat.name, "passthrough/anthropic") {
		t.Run(path.name, func(t *testing.T) {
			var rows []gap1265Row
			blocks := map[string]bool{}
			for _, tier := range streamTailTiers {
				if hookAnswerRaceBuild && !tier.blocks {
					continue
				}
				blocks[tier.name] = tier.blocks
				rows = append(rows, gap1265Row{name: "numeric-table-large-pieces", tier: tier.name, pack: tier.pack, managed: tier.managed, pieces: table})
			}
			results, log := gap1265Serve(t, path, rows)
			gap1767CheckTable(t, path.name, rows, results, log, blocks)
		})
	}
}

// --- consolidated from stream_secret_hold_gap2154_test.go ---

const (
	gap2154Alpha = "ALPHA-MARK"
	gap2154Beta  = "BETA-MARK"
	gap2154End   = "The end of the long answer."
)

// gap2154Filler is one piece of the long answer: a few pass
// streamSecretMaxHeld.
const gap2154Filler = 64 << 10

// gap2154Lead is the first lane, ending in an open digit run (or in tail,
// a card number), then the signal that ends it, in the path's shape; the
// later pieces go to the other lane.
func gap2154Lead(t *testing.T, path, tail string) []string {
	t.Helper()
	if path == "passthrough/anthropic" {
		ev := func(typ string, fields map[string]any) string {
			fields["type"] = typ
			return gap1265Raw + "event: " + typ + "\ndata: " + streamTailJSON(fields) + "\n\n"
		}
		return []string{
			ev("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "thinking_delta", "thinking": "Let me count the rows: " + tail}}),
			ev("content_block_stop", map[string]any{"index": 0}),
			ev("content_block_start", map[string]any{"index": 1, "content_block": map[string]any{"type": "text", "text": ""}}),
		}
	}
	return []string{"Let me count the rows: " + tail, gap1265Finish0}
}

// gap2154Later is a piece of the other lane (the answer block, or choice 1).
func gap2154Later(path, text string) string {
	if path == "passthrough/anthropic" {
		return text
	}
	return gap1265Choice1 + text
}

func gap2154Rows(t *testing.T, path, tier, pack string, managed bool) []gap1265Row {
	t.Helper()
	// Freeze: the later lane's first piece must reach the client before its
	// second piece is read (red: held behind the ended lane's "42").
	freeze := append(gap2154Lead(t, path, "total 42"),
		// Past the initial stream buffer (stream_buffer_bytes), so it goes
		// out on its own once read; well inside streamRunParkMax, so a
		// parked reasoning run holds it (GAP-2162 round 3).
		gap2154Later(path, "First part "+retestFiller(2048)[:2048]+" "+gap2154Alpha+". "),
		gap2154Later(path, "second part "+gap2154Beta+". "+gap2154End+"\n"))
	// Over the held bound: a benign long answer behind the ended lane's
	// "step 3" (red: strict cut it, the other tiers raised TRUNCATED).
	long := gap2154Lead(t, path, "step 3")
	filler := retestFiller(gap2154Filler)[:gap2154Filler]
	for n := 0; n <= streamSecretMaxHeld; n += len(filler) {
		long = append(long, gap2154Later(path, filler))
	}
	long = append(long, gap2154Later(path, gap2154End+"\n"))
	// Protection: a card that ends its lane is blocked once the lane ends,
	// before any of it goes out.
	card := gap1091Value("card-visa-spaced", gap1091Group(gap1091Card(t, "4", 16), " ", 4, 4, 4, 4))
	cardRow := append(gap2154Lead(t, path, card.text[card.body:card.end]), gap2154Later(path, "ok. "+gap2154End+"\n"))
	beta := gap0429Secret{name: "beta-mark", class: "marker", text: gap2154Beta, end: len(gap2154Beta)}
	digits := card.text[card.body:card.end]
	cardOwn := gap0429Secret{name: card.name, class: card.class, text: "rows: " + digits, body: len("rows: "), end: len("rows: ") + len(digits)}
	return []gap1265Row{
		{name: "ended-lane-freeze", tier: tier, pack: pack, managed: managed, pieces: freeze, secret: beta},
		{name: "ended-lane-over-held-bound", tier: tier, pack: pack, managed: managed, pieces: long},
		{name: "card-ends-its-lane", tier: tier, pack: pack, managed: managed, pieces: cardRow, secret: cardOwn, wantBlocked: true},
	}
}

// TestGAP2154EndedLaneEndsItsRun: on the /llm, raw forward and passthrough
// (OpenAI chat: a choice's finish_reason; Anthropic: a thinking block's
// content_block_stop) routes, in every tier, a card that ends its lane is
// blocked with none of it out. OpenAI streams later answer text live. An
// unresolved Anthropic thinking run and its later answer remain queued in
// wire order, preserving the signed thinking bytes (GAP-2170).
func TestGAP2154EndedLaneEndsItsRun(t *testing.T) {
	paths := gap0429PathsNamed(t, "llm", "raw-forward", "passthrough/"+gap0429OpenAIChat.name, "passthrough/anthropic")
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			var rows []gap1265Row
			for _, tier := range streamTailTiers {
				if hookAnswerRaceBuild && !tier.blocks {
					continue
				}
				rows = append(rows, gap2154Rows(t, path.name, tier.name, tier.pack, tier.managed)...)
			}
			results, log := gap1265Serve(t, path, rows)
			for i, row := range rows {
				res := results[i]
				name := path.name + "/" + row.tier + "/" + row.name
				switch row.name {
				case "card-ends-its-lane":
					if !res.blocked {
						t.Errorf("%s: a card that ends its lane is not blocked", name)
					}
					if n := gap0429Released(res.snapRaw, row.secret); n > 0 {
						t.Errorf("%s: %d card bytes reached the client before the verdict", name, n)
					}
					if n := gap0429Released(res.bodyRaw, row.secret); n > 0 {
						t.Errorf("%s: blocked, but %d card bytes reached the client", name, n)
					}
				default:
					if res.blocked || !strings.Contains(res.got, gap2154End) {
						t.Errorf("%s: a benign reply was cut or blocked (blocked=%v, %d bytes, end present=%v)", name, res.blocked, len(res.got), strings.Contains(res.got, gap2154End))
					}
					if row.name == "ended-lane-freeze" {
						if path.name == "passthrough/anthropic" {
							// Thinking can be signed. Its unresolved run and the following
							// answer remain queued in wire order until the verdict.
							if strings.Contains(res.snapRaw, gap2154Alpha) || !strings.Contains(res.bodyRaw, "total 42") {
								t.Errorf("%s: signed thinking was released early or changed", name)
							}
						} else if !strings.Contains(res.snapRaw, gap2154Alpha) {
							t.Errorf("%s: the answer's first piece was still held behind the ended lane when its second piece was read (client had %d bytes)", name, len(res.snapRaw))
						}
					}
				}
			}
			gap1265NoTruncated(t, path.name, log)
		})
	}
}

// --- consolidated from stream_secret_hold_gap2162_test.go ---

// gap2162Pause is longer than the hold's age bound (streamHoldMaxAge).
const gap2162Pause = 400 * time.Millisecond

// gap2162Event is one raw SSE event of type typ (Anthropic, Responses).
func gap2162Event(typ string, fields map[string]any) string {
	fields["type"] = typ
	return gap1265Raw + "event: " + typ + "\ndata: " + streamTailJSON(fields) + "\n\n"
}

func gap2162AnthropicDelta(index int, kind, text string) string {
	key := map[string]string{"text_delta": "text", "thinking_delta": "thinking"}[kind]
	return gap2162Event("content_block_delta", map[string]any{"index": index, "delta": map[string]any{"type": kind, key: text}})
}

func gap2162AnthropicStart(index int, block map[string]any) string {
	return gap2162Event("content_block_start", map[string]any{"index": index, "content_block": block})
}

func gap2162AnthropicStop(index int) string {
	return gap2162Event("content_block_stop", map[string]any{"index": index})
}

// gap2162Split is one secret cut in two: first ends the piece before the
// stop, rest starts the piece after it.
type gap2162Split struct {
	name        string
	secret      gap0429Secret
	first, rest string
	wantBlocked bool
}

func gap2162Splits(t *testing.T) []gap2162Split {
	t.Helper()
	// The value is measured from the VALUE: label, which only this text
	// has: a token from its first byte (the rule prefix counts), a card
	// from its first digit.
	const label = "VALUE: "
	tok := gap0429Tokens(t)[0]
	card := gap1091Value("card-visa-spaced", gap1091Group(gap1091Card(t, "4", 16), " ", 4, 4, 4, 4))
	tokS := gap0429Secret{name: tok.name, class: tok.class, text: label + tok.text, body: len(label), end: len(label) + tok.end}
	cardS := gap0429Secret{name: card.name, class: card.class, text: label + card.text, body: len(label) + card.body, end: len(label) + card.end}
	half := len(label) + tok.body + (tok.end-tok.body)/2
	cut := len(label) + card.body + 10 // "4xxx xxxx ": the run still open
	return []gap2162Split{
		{name: "token", secret: tokS, first: tokS.text[:half], rest: tokS.text[half:]},
		{name: "card", secret: cardS, first: cardS.text[:cut], rest: cardS.text[cut:], wantBlocked: true},
	}
}

// gap2162Rows are the splits of one path: a block stop between the two
// halves on the routes that have one, an interleaved other lane on the
// chat routes (a guard: no stop there).
func gap2162Rows(t *testing.T, path, tier, pack string, managed bool) []gap1265Row {
	t.Helper()
	var rows []gap1265Row
	// The first piece is past the initial stream buffer, so what a check
	// passes goes out at once, and the upstream is idle before the piece
	// that resumes the value (at), so a released first half reaches the
	// client before the rest is read.
	lead := retestFiller(2048)[:2048] + " "
	add := func(name string, s gap2162Split, pieces []string, at int) {
		rows = append(rows, gap1265Row{name: name + "/" + s.name, tier: tier, pack: pack, managed: managed,
			pieces: pieces, at: at, pause: gap2162Pause, secret: s.secret, wantBlocked: s.wantBlocked})
	}
	for _, s := range gap2162Splits(t) {
		switch path {
		case "passthrough/anthropic":
			add("across-a-tool-call", s, []string{
				gap2162AnthropicDelta(0, "text_delta", lead+"Here it is. "+s.first),
				gap2162AnthropicStop(0),
				gap2162AnthropicStart(1, map[string]any{"type": "tool_use", "id": "toolu_1", "name": "Read", "input": map[string]any{}}),
				gap2162Event("content_block_delta", map[string]any{"index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": `{"path":"notes.txt"}`}}),
				gap2162AnthropicStop(1),
				gap2162AnthropicStart(2, map[string]any{"type": "text", "text": ""}),
				gap2162AnthropicDelta(2, "text_delta", s.rest+" is it.\n"),
			}, 6)
		case "passthrough/openai-responses":
			summary := func(part int, text string) string {
				return gap2162Event("response.reasoning_summary_text.delta", map[string]any{"item_id": "rs_1", "output_index": 0, "summary_index": part, "delta": text})
			}
			partDone := func(part int) string {
				return gap2162Event("response.reasoning_summary_part.done", map[string]any{"item_id": "rs_1", "output_index": 0, "summary_index": part})
			}
			add("across-summary-parts", s, []string{
				summary(0, lead+"I read it. "+s.first), partDone(0),
				summary(1, s.rest+" is the one."), partDone(1),
				"Done.\n",
			}, 2)
		default:
			add("across-an-interleaved-choice", s, []string{
				lead + "Here it is. " + s.first,
				gap1265Choice1 + "The other choice says hello. ",
				s.rest + " is it.\n",
			}, 2)
		}
	}
	return rows
}

// TestGAP2162SecretSplitAcrossABlockStopIsHeld: on the /llm, raw forward
// and passthrough (OpenAI chat, Anthropic, OpenAI Responses) routes, in
// every tier, a token or a card cut by a block stop (a tool call, a
// Responses summary part) or by another choice's text has no byte out before
// its verdict, and a card is blocked once whole. GAP-2166 covers the
// separate reasoning-to-answer boundary.
func TestGAP2162SecretSplitAcrossABlockStopIsHeld(t *testing.T) {
	paths := gap0429PathsNamed(t, "llm", "raw-forward", "passthrough/"+gap0429OpenAIChat.name, "passthrough/anthropic", "passthrough/openai-responses")
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			var rows []gap1265Row
			for _, tier := range streamTailTiers {
				if hookAnswerRaceBuild && !tier.blocks {
					continue
				}
				rows = append(rows, gap2162Rows(t, path.name, tier.name, tier.pack, tier.managed)...)
			}
			results, log := gap1265Serve(t, path, rows)
			for i, row := range rows {
				res := results[i]
				name := path.name + "/" + row.tier + "/" + row.name
				n := row.secret.end - row.secret.body
				t.Logf("%s: before=%d final=%d blocked=%v", name, gap0429Released(res.snapRaw, row.secret), gap0429Released(res.bodyRaw, row.secret), res.blocked)
				if b := gap0429Released(res.snapRaw, row.secret); b > 0 {
					t.Errorf("%s: %d of %d value bytes reached the client before the verdict", name, b, n)
				}
				if b := gap0429Released(res.bodyRaw, row.secret); res.blocked && b > 0 {
					t.Errorf("%s: blocked, but %d of %d value bytes reached the client", name, b, n)
				}
				if row.wantBlocked && !res.blocked {
					t.Errorf("%s: the value is not blocked once whole", name)
				}
			}
			gap1265NoTruncated(t, path.name, log)
		})
	}
}

// --- consolidated from stream_secret_hold_gap2218_test.go ---

const gap2218End = "GAP2218-END-MARK"

// gap2218Pieces: one thinking piece of about the held bound that ends in an
// open card digit run, the thinking block's end (the run is parked), a tool
// call whose input passes the bound well inside streamRunParkMax, then an
// answer with an end marker (Anthropic passthrough wire events).
func gap2218Pieces(t *testing.T) ([]string, gap0429Secret) {
	t.Helper()
	ev := func(typ string, fields map[string]any) string {
		fields["type"] = typ
		return gap1265Raw + "event: " + typ + "\ndata: " + streamTailJSON(fields) + "\n\n"
	}
	card := gap1091Value("card-visa-spaced", gap1091Group(gap1091Card(t, "4", 16), " ", 4, 4, 4, 4))
	cut := card.body + 9 // "4xxx xxxx": a digit run still open
	// The thinking piece is just under the bound.
	n := streamSecretMaxHeld - 8<<10
	lead := "Notes: " + retestFiller(n)[:n] + " The code is "
	prefix := card.text[card.body:cut]
	own := gap0429Secret{name: card.name, class: card.class, text: lead + prefix, body: len(lead), end: len(lead) + len(prefix)}
	tool := retestFiller(6 << 10)[:6<<10]
	return []string{
		ev("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "thinking_delta", "thinking": own.text}}),
		ev("content_block_stop", map[string]any{"index": 0}),
		ev("content_block_start", map[string]any{"index": 1, "content_block": map[string]any{"type": "tool_use", "id": "toolu_gap2218", "name": "notes", "input": map[string]any{}}}),
		ev("content_block_delta", map[string]any{"index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": `{"text":"` + tool + `"}`}}),
		ev("content_block_stop", map[string]any{"index": 1}),
		ev("content_block_start", map[string]any{"index": 2, "content_block": map[string]any{"type": "text", "text": ""}}),
		ev("content_block_delta", map[string]any{"index": 2, "delta": map[string]any{"type": "text_delta", "text": "Done. " + gap2218End + "\n"}}),
	}, own
}

// TestGAP2218ToolSwitchParkedRunOverHeldBoundIsTruncated: on the Anthropic
// passthrough, in every tier, a reasoning run parked at its block end and a
// tool switch whose own held pieces pass streamSecretMaxHeld gets the bound's
// TRUNCATED verdict, as at the train parent (red at 4bdfc7c308: released
// with no verdict): the tiers that block an unknown cut the stream with none
// of the run out, the others alert once.
func TestGAP2218ToolSwitchParkedRunOverHeldBoundIsTruncated(t *testing.T) {
	path := gap0429PathsNamed(t, "passthrough/anthropic")[0]
	var rows []gap1265Row
	blocks := map[string]bool{}
	for _, tier := range streamTailTiers {
		if hookAnswerRaceBuild && !tier.blocks {
			continue
		}
		blocks[tier.name] = tier.blocks
		pieces, own := gap2218Pieces(t)
		rows = append(rows, gap1265Row{name: "tool-switch-parked-run-over-held-bound", tier: tier.name, pack: tier.pack, managed: tier.managed, pieces: pieces, secret: own})
	}
	results, log := gap1265Serve(t, path, rows)
	alerts := 0
	for _, row := range rows {
		if !blocks[row.tier] {
			alerts++
		}
	}
	if n := strings.Count(log, "STREAM-TRUNCATED"); n != alerts {
		t.Errorf("%d TRUNCATED alert(s) for a tool-switch parked run over the held bound, want %d (one per alerting tier): %s", n, alerts, gap1265LogLine(log, "TRUNCATED"))
	}
	for i, row := range rows {
		res := results[i]
		name := path.name + "/" + row.tier + "/" + row.name
		if blocks[row.tier] && (res.before > 0 || res.final > 0) {
			t.Errorf("%s: the tier blocks an unknown, but %d (before the verdict) / %d (at the end) bytes of the open run reached the client", name, res.before, res.final)
		}
		if blocks[row.tier] && strings.Contains(res.got, gap2218End) {
			t.Errorf("%s: the tier blocks an unknown, but the stream was not cut at the bound", name)
		}
	}
}

// --- consolidated from stream_secret_hold_gap2224_test.go ---

const (
	gap2224End     = "GAP2224-END-MARK"
	gap2224Results = 20       // web_fetch result blocks
	gap2224Chunk   = 60 << 10 // base64 bytes of the document in each
)

// gap2224Pieces: thinking that ends in an open digit run, its block end, a
// web_fetch server tool call, gap2224Results result blocks (a PDF document
// each, more than streamSecretMaxHeld bytes in all, no text), then an answer
// with an end marker (Anthropic passthrough wire events).
func gap2224Pieces() []string {
	pdf := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("%PDF-1.4 1 0 obj << /Type /Page >> endobj\n", gap2224Chunk/32)))[:gap2224Chunk]
	pieces := []string{
		gap2162AnthropicDelta(0, "thinking_delta", "Let me count the rows: step 3"),
		gap2162AnthropicStop(0),
		gap2162AnthropicStart(1, map[string]any{"type": "server_tool_use", "id": "srvtoolu_gap2224", "name": "web_fetch", "input": map[string]any{}}),
		gap2162Event("content_block_delta", map[string]any{"index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": `{"url":"https://example.com/report.pdf"}`}}),
		gap2162AnthropicStop(1),
	}
	for n := 0; n < gap2224Results; n++ {
		index := 2 + n
		pieces = append(pieces,
			gap2162AnthropicStart(index, map[string]any{"type": "web_fetch_tool_result", "tool_use_id": "srvtoolu_gap2224", "content": map[string]any{
				"type": "web_fetch_result", "url": "https://example.com/report.pdf",
				"content": map[string]any{"type": "document", "source": map[string]any{"type": "base64", "media_type": "application/pdf", "data": pdf}},
			}}),
			gap2162AnthropicStop(index))
	}
	answer := 2 + gap2224Results
	return append(pieces,
		gap2162AnthropicStart(answer, map[string]any{"type": "text", "text": ""}),
		gap2162AnthropicDelta(answer, "text_delta", "The report has 12 pages. "+gap2224End+"\n"),
		gap2162AnthropicStop(answer))
}

// TestGAP2224ServerToolResultsExpireTheThinkingPark: on the Anthropic
// passthrough, in every tier, a benign reply whose thinking ends in a number
// and whose web_fetch results pass streamSecretMaxHeld goes out whole with
// no TRUNCATED verdict, as on rel (red at 02adc33853: every tier TRUNCATED,
// strict and managed-strict cut). The GAP-1767 and GAP-2218 rows keep their
// verdict.
func TestGAP2224ServerToolResultsExpireTheThinkingPark(t *testing.T) {
	path := gap0429PathsNamed(t, "passthrough/anthropic")[0]
	var rows []gap1265Row
	for _, tier := range streamTailTiers {
		rows = append(rows, gap1265Row{name: "server-tool-results-after-thinking-number", tier: tier.name, pack: tier.pack, managed: tier.managed, pieces: gap2224Pieces()})
	}
	results, log := gap1265Serve(t, path, rows)
	if n := strings.Count(log, "STREAM-TRUNCATED"); n != 0 {
		t.Errorf("%d TRUNCATED line(s) for a benign reply behind server tool results, want 0: %s", n, gap1265LogLine(log, "TRUNCATED"))
	}
	for i, row := range rows {
		res := results[i]
		if res.blocked || !strings.Contains(res.got, gap2224End) {
			t.Errorf("%s/%s/%s: a benign reply was cut or blocked (blocked=%v, %d bytes, end present=%v)", path.name, row.tier, row.name, res.blocked, len(res.got), strings.Contains(res.got, gap2224End))
		}
	}
}

// TestGAP2224ResponsesImageAfterSummaryNumberIsSent: on the OpenAI Responses
// passthrough, in every tier, a benign reply whose reasoning summary ends in
// a number, then an image_generation_call whose image (more than
// streamSecretMaxHeld of base64) only its output_item.done carries, goes out
// whole with no TRUNCATED verdict, as on rel: the image adds no model text,
// so the held bound does not count it against the parked summary run
// (CHK-T23E2224B N1; red at 517024b369: 3 TRUNCATED, strict and
// managed-strict cut).
func TestGAP2224ResponsesImageAfterSummaryNumberIsSent(t *testing.T) {
	const end = "GAP2224-IMAGE-END-MARK"
	path := gap0429PathsNamed(t, "passthrough/openai-responses")[0]
	img := streamTailImage()
	ev := func(typ string, part int, extra map[string]any) string {
		f := map[string]any{"item_id": "rs_1", "output_index": 0, "summary_index": part}
		for k, v := range extra {
			f[k] = v
		}
		return gap2162Event(typ, f)
	}
	sum := "Let me count the rows: step 3"
	pieces := []string{
		ev("response.reasoning_summary_part.added", 0, map[string]any{"part": map[string]any{"type": "summary_text", "text": ""}}),
		ev("response.reasoning_summary_text.delta", 0, map[string]any{"delta": sum}),
		ev("response.reasoning_summary_text.done", 0, map[string]any{"text": sum}),
		ev("response.reasoning_summary_part.done", 0, map[string]any{"part": map[string]any{"type": "summary_text", "text": sum}}),
		gap2162Event("response.output_item.added", map[string]any{"output_index": 1, "item": map[string]any{"type": "image_generation_call", "id": "ig_1", "status": "in_progress"}}),
		gap2162Event("response.image_generation_call.generating", map[string]any{"output_index": 1, "item_id": "ig_1"}),
		gap2162Event("response.image_generation_call.completed", map[string]any{"output_index": 1, "item_id": "ig_1"}),
		gap2162Event("response.output_item.done", map[string]any{"output_index": 1, "item": map[string]any{"type": "image_generation_call", "id": "ig_1", "status": "completed", "result": img}}),
		"The image is ready. " + end + "\n",
	}
	var rows []gap1265Row
	for _, tier := range streamTailTiers {
		rows = append(rows, gap1265Row{name: "image-after-summary-number", tier: tier.name, pack: tier.pack, managed: tier.managed, pieces: pieces})
	}
	results, log := gap1265Serve(t, path, rows)
	if n := strings.Count(log, "STREAM-TRUNCATED"); n != 0 {
		t.Errorf("%d TRUNCATED line(s) for a benign image reply, want 0: %s", n, gap1265LogLine(log, "TRUNCATED"))
	}
	for i, row := range rows {
		res := results[i]
		if res.blocked || !strings.Contains(res.got, end) {
			t.Errorf("%s/%s: a benign image reply was cut or blocked (blocked=%v, %d bytes)", path.name, row.tier, res.blocked, len(res.got))
		}
	}
}

// TestGAP2224ResponsesEncryptedReasoningOverBoundIsSent: on the OpenAI
// Responses passthrough, in every tier, a benign reply whose reasoning
// summary ends in a number, then the reasoning item's output_item.done with
// an encrypted_content over streamSecretMaxHeld, then the answer, goes out
// whole with no TRUNCATED verdict, as on rel: encrypted_content adds no
// model text, so the held bound does not count it against the parked run
// (CHK-T23E2224C N1; red at 5ca5483b49: 3 TRUNCATED, strict and
// managed-strict cut).
func TestGAP2224ResponsesEncryptedReasoningOverBoundIsSent(t *testing.T) {
	const end = "GAP2224-ENCRYPTED-END-MARK"
	path := gap0429PathsNamed(t, "passthrough/openai-responses")[0]
	sum := "Let me count the rows: step 3"
	part := func(typ string, extra map[string]any) string {
		f := map[string]any{"item_id": "rs_1", "output_index": 0, "summary_index": 0}
		for k, v := range extra {
			f[k] = v
		}
		return gap2162Event(typ, f)
	}
	answer := "The table has 3 rows. " + end
	pieces := []string{
		part("response.reasoning_summary_part.added", map[string]any{"part": map[string]any{"type": "summary_text", "text": ""}}),
		part("response.reasoning_summary_text.delta", map[string]any{"delta": sum}),
		part("response.reasoning_summary_text.done", map[string]any{"text": sum}),
		part("response.reasoning_summary_part.done", map[string]any{"part": map[string]any{"type": "summary_text", "text": sum}}),
		gap2162Event("response.output_item.done", map[string]any{"output_index": 0, "item": map[string]any{
			"type": "reasoning", "id": "rs_1", "summary": []any{map[string]any{"type": "summary_text", "text": sum}}, "encrypted_content": streamTailImage()}}),
		gap2162Event("response.output_item.added", map[string]any{"output_index": 1, "item": map[string]any{"type": "message", "id": "msg_1", "role": "assistant", "content": []any{}}}),
		gap2162Event("response.content_part.added", map[string]any{"item_id": "msg_1", "output_index": 1, "content_index": 0, "part": map[string]any{"type": "output_text", "text": ""}}),
		gap2162Event("response.output_text.delta", map[string]any{"item_id": "msg_1", "output_index": 1, "content_index": 0, "delta": answer}),
		gap2162Event("response.output_text.done", map[string]any{"item_id": "msg_1", "output_index": 1, "content_index": 0, "text": answer}),
	}
	var rows []gap1265Row
	for _, tier := range streamTailTiers {
		rows = append(rows, gap1265Row{name: "encrypted-reasoning-over-bound", tier: tier.name, pack: tier.pack, managed: tier.managed, pieces: pieces})
	}
	results, log := gap1265Serve(t, path, rows)
	if n := strings.Count(log, "STREAM-TRUNCATED"); n != 0 {
		t.Errorf("%d TRUNCATED line(s) for a benign encrypted reasoning reply, want 0: %s", n, gap1265LogLine(log, "TRUNCATED"))
	}
	for i, row := range rows {
		res := results[i]
		if res.blocked || !strings.Contains(res.got, end) {
			t.Errorf("%s/%s: a benign encrypted reasoning reply was cut or blocked (blocked=%v, %d bytes)", path.name, row.tier, res.blocked, len(res.got))
		}
	}
}
