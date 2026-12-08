// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/substrate/kit"
	"github.com/defenseclaw/defenseclaw/internal/substrate/relaytls"
	"github.com/gorilla/websocket"
)

// --- consolidated from gap0151_test.go ---

// GAP-0151: the E9 warning of an open-source agent that signs in travels in
// the hello (and the status), so the launcher can show it where a
// full-screen agent cannot erase it; other agents have none.
func TestHelloCarriesTheSigninWarning(t *testing.T) {
	ag := signinServer("antigravity", false, nil)
	if err := ag.init(); err != nil {
		t.Fatal(err)
	}
	if w := ag.hello("", nil).Warning; !strings.Contains(w, "snapshot") {
		t.Fatalf("hello warning %q, want the snapshot warning", w)
	}
	b := EncodeControl(ag.hello("", nil))
	_, p, _ := Decode(b)
	if c, err := DecodeControl(p); err != nil || c.Warning != ag.agent.Banner {
		t.Fatalf("decoded hello %+v %v", c, err)
	}
	cc := signinServer("claudecode", false, nil)
	if err := cc.init(); err != nil {
		t.Fatal(err)
	}
	if w := cc.hello("", nil).Warning; w != "" {
		t.Fatalf("claudecode hello warning %q, want none", w)
	}
}

// --- consolidated from gap0170_input_test.go ---

// helloOf dials the relay with query q and returns its hello.
func helloOf(t *testing.T, srv *httptest.Server, tok, q string) (*websocket.Conn, Control) {
	t.Helper()
	d := websocket.Dialer{Subprotocols: []string{Subprotocol}, HandshakeTimeout: 5 * time.Second}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+tok)
	c, _, err := d.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/dcrelay/1/ws?cols=100&rows=30"+q, h)
	if err != nil {
		t.Fatal(err)
	}
	var hello Control
	readUntil(t, c, "ctl:hello", func(cc Control) {
		if cc.Type == CtlHello {
			hello = cc
		}
	})
	return c, hello
}

// GAP-0170: every attachment's hello names its input count; a reconnect
// that resumes it is told how many DATA bytes the relay wrote to the agent
// from it, only when it is the same person's.
func TestHelloSaysWhatTheLastAttachmentDelivered(t *testing.T) {
	needLinux(t)
	s, _, ec := testServer(t, []string{"sh", "-c", `while read l; do echo "got:$l"; done`})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	tok := func(person string) string {
		return ec.token(t, claims(time.Now(), func(c map[string]any) {
			if person != "" {
				c["sub"] = person
			}
		}), TokenType)
	}
	c1, h1 := helloOf(t, srv, tok(""), "")
	if h1.Input == "" || h1.Received != nil {
		t.Fatalf("first hello %+v, want an input id and no received count", h1)
	}
	c1.WriteMessage(websocket.BinaryMessage, Encode(FrameData, []byte("abc\r")))
	c1.WriteMessage(websocket.BinaryMessage, Encode(FrameData, []byte("de\r")))
	readUntil(t, c1, "got:de", nil)
	c1.Close()

	c2, h2 := helloOf(t, srv, tok(""), "&resume="+h1.Input)
	defer c2.Close()
	if h2.Received == nil || *h2.Received != 7 || h2.Input == "" || h2.Input == h1.Input {
		t.Fatalf("resumed hello %+v, want received 7 and a new input id", h2)
	}
	c3, h3 := helloOf(t, srv, tok("mallory@example.test"), "&resume="+h1.Input)
	defer c3.Close()
	if h3.Received != nil {
		t.Fatalf("another person's resume got a count: %+v", h3)
	}
	c4, h4 := helloOf(t, srv, tok(""), "&resume=unknown")
	defer c4.Close()
	if h4.Received != nil {
		t.Fatalf("an unknown resume got a count: %+v", h4)
	}
}

// The counts kept are bounded: the oldest attachment's goes first.
func TestInputCountsAreBounded(t *testing.T) {
	s := NewServer(Options{})
	first, _, _ := s.countInput("alice", "")
	for i := 0; i < maxInputCounts; i++ {
		s.countInput("alice", "")
	}
	if _, _, got := s.countInput("alice", first); got != nil || len(s.inputs) != maxInputCounts {
		t.Fatalf("kept %d counts, first still known: %v", len(s.inputs), got != nil)
	}
}

// --- consolidated from gap0326_task_test.go ---

func faultRun(t *testing.T, code string, extraEnv map[string]string) (TaskEnd, *eventLog) {
	t.Helper()
	cfg := stallConfig("fault")
	cfg.Relay.Env = map[string]string{"CODE": code}
	for k, v := range extraEnv {
		cfg.Relay.Env[k] = v
	}
	var log eventLog
	end := runWithin(t, 30*time.Second, func() TaskEnd {
		return RunHeadless(context.Background(), cfg, TaskRequest{Prompt: "x"},
			HeadlessOptions{Stall: time.Hour, Tick: time.Hour, Usage: flat}, log.emit)
	})
	return end, &log
}

func TestGAP0326AgentExitZeroAfterAnOutageIsNotASuccess(t *testing.T) {
	end, log := faultRun(t, "0", nil)
	if end.ExitCode != 75 || end.Stalled {
		t.Fatalf("an agent that exited 0 after an unanswered hook call: end %+v, want exit 75 (interrupted), not a success", end)
	}
	for _, want := range []string{"did not answer 1 hook call", "PostToolUse at 2026-11-15T06:32:10Z", "may not have run", "exit code 75"} {
		if !strings.Contains(end.Cause, want) {
			t.Fatalf("cause %q does not say %q", end.Cause, want)
		}
	}
	if got := log.text("error"); !strings.Contains(got, "defenseclaw: "+end.Cause) {
		t.Fatalf("logs do not show the cause; error events: %q", got)
	}
	// The template's environment cannot redirect the file away from the relay.
	end, _ = faultRun(t, "0", map[string]string{"DEFENSECLAW_TASK_FAULTS": "/dev/null"})
	if end.ExitCode != 75 {
		t.Fatalf("a template DEFENSECLAW_TASK_FAULTS hid the outage: end %+v", end)
	}
}

func TestGAP0326AgentFailureAfterAnOutageKeepsItsCode(t *testing.T) {
	end, _ := faultRun(t, "3", nil)
	if end.ExitCode != 3 || !strings.Contains(end.Cause, "did not answer 1 hook call") || strings.Contains(end.Cause, "exit code 75") {
		t.Fatalf("an agent that failed after an outage: end %+v, want its own exit 3 and the outage cause", end)
	}
}

func TestGAP0326TaskWithoutFaultsIsUnchanged(t *testing.T) {
	cfg := stallConfig("faults-env")
	var log eventLog
	end := runWithin(t, 30*time.Second, func() TaskEnd {
		return RunHeadless(context.Background(), cfg, TaskRequest{Prompt: "x"},
			HeadlessOptions{Stall: time.Hour, Tick: time.Hour, Usage: flat}, log.emit)
	})
	if end.ExitCode != 0 || end.Cause != "" {
		t.Fatalf("a clean run: end %+v, want exit 0 and no cause", end)
	}
	if !strings.Contains(log.text("stdout"), "faults=set") {
		t.Fatalf("the agent did not get DEFENSECLAW_TASK_FAULTS: %q", log.text("stdout"))
	}
}

// --- consolidated from gap0414_test.go ---

// GAP-0414: through the gateway's attach route every request carries a new
// session token (a new jti) for the same person. A long-poll attachment must
// take the reads and writes that follow its open; before the fix every one
// was 404 and the launcher reopened until the per-person cap answered 429,
// which it showed as "The cluster is full".
func TestGAP0414LongPollTakesFreshTokensOfTheSamePerson(t *testing.T) {
	needLinux(t)
	s, _, ec := testServer(t, []string{"sh", "-c", `while read l; do echo "lp:$l"; done`})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	fresh := func() string { return ec.token(t, claims(time.Now(), nil), TokenType) }
	do := func(method, path string, body []byte) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+fresh())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := do("POST", "/dcrelay/1/poll?cols=80&rows=24", nil)
	var open struct{ ID string }
	_ = json.NewDecoder(resp.Body).Decode(&open)
	resp.Body.Close()
	if open.ID == "" {
		t.Fatalf("open %d", resp.StatusCode)
	}
	in := AppendStream(nil, Encode(FrameData, []byte("hello\r")))
	if r := do("POST", "/dcrelay/1/poll/"+open.ID, in); r.StatusCode != http.StatusNoContent {
		t.Fatalf("write with the next request's token: %d (the attachment is bound to the token that opened it)", r.StatusCode)
	}
	cursor := "0"
	var screen strings.Builder
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(screen.String(), "lp:hello") {
		r := do("GET", "/dcrelay/1/poll/"+open.ID+"?cursor="+cursor, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("read with a fresh token: %d", r.StatusCode)
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		r.Body.Close()
		cursor = r.Header.Get("X-Dcrelay-Cursor")
		frames, err := SplitStream(b.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range frames {
			if ft, p, _ := Decode(f); ft == FrameData {
				screen.Write(p)
			}
		}
	}
	if !strings.Contains(screen.String(), "lp:hello") {
		t.Fatalf("screen %q", screen.String())
	}
	// Still bound to the person: another person's token sees nothing.
	other := ec.token(t, claims(time.Now(), func(c map[string]any) { c["sub"] = "bob@example.test" }), TokenType)
	req, _ := http.NewRequest("GET", srv.URL+"/dcrelay/1/poll/"+open.ID+"?cursor=0", nil)
	req.Header.Set("Authorization", "Bearer "+other)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("another person's read: %d", r.StatusCode)
	}
	if r := do("DELETE", "/dcrelay/1/poll/"+open.ID, nil); r.StatusCode != http.StatusNoContent {
		t.Fatalf("delete %d", r.StatusCode)
	}
}

// --- consolidated from gap0795_exec_test.go ---

// GAP-0795: a relay of the agent's own user answers a git operation with
// ExitGitUnseparated (the launcher then runs the in-actor review with a
// warning); it never runs GitCommand as a program.
func TestGAP0795UnseparatedRelayAnswersGitOp(t *testing.T) {
	var w bytes.Buffer
	runExec(context.Background(), ExecRequest{Argv: []string{GitCommand, "review", "/x", "https://h/r.git", strings.Repeat("a", 40), "p", "r"}}, t.TempDir(), &w, func() {}, nil)
	b, code := w.Bytes(), ""
	for len(b) >= 5 {
		n := int(binary.BigEndian.Uint32(b[1:5]))
		if b[0] == ExecExit {
			code = string(b[5 : 5+n])
		}
		b = b[5+n:]
	}
	if code != "96" {
		t.Fatalf("exit %q, want 96 (ExitGitUnseparated)", code)
	}
}

// --- consolidated from gap0929_rejected_test.go ---

// GAP-0929: when the gateway refuses the relay's certificate at a
// handshake (an emergency CA rotation dropped its CA, or recover cleared
// it), the relay asks again at once, not at half life; a renewal refused
// as renewal_ca_dropped is asked again without proof.
func TestGAP0929RelayRenewsWhenTheGatewayRefusesItsCert(t *testing.T) {
	c, k, err := relaytls.GenerateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := relaytls.LoadCA(c, k)
	if err != nil {
		t.Fatal(err)
	}
	var reqs, proofless atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		var in CertRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Proof != "" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Forbidden","reason":"renewal_ca_dropped"}`))
			return
		}
		proofless.Add(1)
		der, _ := base64.StdEncoding.DecodeString(in.CSR)
		p, err := ca.Sign(der, "aaaa-0001", time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(CertResponse{Cert: string(p)})
	}))
	t.Cleanup(srv.Close)
	cs := &CertSource{URL: srv.URL, Client: srv.Client(), Self: func() (Identity, error) {
		return Identity{Atespace: "s", Name: "a", UID: "aaaa-0001"}, nil
	}}
	first, err := cs.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	failed := make(chan error, 4)
	sp := relaytls.Split(ln.Addr(), cs.ServerConfig(), func(err error) { cs.Rejected(err); failed <- err })
	go func() { _ = http.Serve(sp.TLS(), http.NotFoundHandler()) }()
	go func() { _ = http.Serve(ln, sp.Handler(http.NotFoundHandler())) }()
	refuse := func() {
		t.Helper()
		// A gateway that no longer trusts the CA (empty pool).
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		conn, err := relaytls.Upgrade(t.Context(), raw, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "uid.aaaa-0001" + relaytls.SANSuffix, MinVersion: tls.VersionTLS13})
		if err == nil {
			_ = conn.Close()
			t.Fatal("the handshake passed")
		}
		select {
		case <-failed:
		case <-time.After(5 * time.Second):
			t.Fatal("the relay did not see the refused handshake")
		}
	}
	refuse()
	second, err := cs.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if second == first || reqs.Load() != 3 || proofless.Load() != 2 {
		t.Fatalf("after a refused handshake: new cert %v, requests %d (want 3), without proof %d (want 2)", second != first, reqs.Load(), proofless.Load())
	}
	// At most once a minute.
	refuse()
	if again, _ := cs.Get(t.Context()); again != second || reqs.Load() != 3 {
		t.Fatalf("a second refused handshake within a minute renewed again (requests %d)", reqs.Load())
	}
	// Other failures (a client that hangs up) do not renew.
	cs.Rejected(&net.OpError{Op: "read", Err: net.ErrClosed})
	if h := cs.cur.Load(); !h.renewAt.After(time.Now()) {
		t.Fatal("a failure that is not the gateway's refusal made the relay renew")
	}
}

// --- consolidated from gap0960_backoff_test.go ---

// GAP-0960: after a request that failed, the relay waits a minute before
// it asks again, however many handshakes come in meanwhile.
func TestGAP0960OneRequestPerMinuteAfterAFailure(t *testing.T) {
	c, k, err := relaytls.GenerateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := relaytls.LoadCA(c, k)
	if err != nil {
		t.Fatal(err)
	}
	var reqs atomic.Int32
	var refuse atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		var in CertRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if refuse.Load() {
			reason := "reissue_refused"
			if in.Proof != "" {
				reason = "renewal_not_live"
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Forbidden","reason":"` + reason + `"}`))
			return
		}
		der, _ := base64.StdEncoding.DecodeString(in.CSR)
		p, err := ca.Sign(der, "aaaa-0001", time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(CertResponse{Cert: string(p)})
	}))
	t.Cleanup(srv.Close)
	now := time.Now()
	cs := &CertSource{URL: srv.URL, Client: srv.Client(), Now: func() time.Time { return now }, Self: func() (Identity, error) {
		return Identity{Atespace: "s", Name: "a", UID: "aaaa-0001"}, nil
	}}
	first, err := cs.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	refuse.Store(true)
	now = now.Add(13 * time.Hour) // past half life
	for i := 0; i < 5; i++ {
		if got, err := cs.Get(t.Context()); err != nil || got != first {
			t.Fatalf("handshake %d after a failed renewal: %v", i, err)
		}
	}
	if n := reqs.Load(); n != 3 { // the first, then one renewal (with proof, then without)
		t.Fatalf("requests after five handshakes: %d (want 3)", n)
	}
	now = now.Add(59 * time.Second)
	_, _ = cs.Get(t.Context())
	if n := reqs.Load(); n != 3 {
		t.Fatalf("asked again within a minute: %d requests", n)
	}
	now = now.Add(2 * time.Second)
	_, _ = cs.Get(t.Context())
	if n := reqs.Load(); n != 5 {
		t.Fatalf("did not ask again after a minute: %d requests (want 5)", n)
	}
	refuse.Store(false)
	now = now.Add(time.Minute)
	if got, err := cs.Get(t.Context()); err != nil || got == first {
		t.Fatalf("renewal after the gateway answers again: %v", err)
	}
	// A relay with no certificate waits too.
	refuse.Store(true)
	fresh := &CertSource{URL: srv.URL, Client: srv.Client(), Now: func() time.Time { return now }, Self: cs.Self}
	before := reqs.Load()
	for i := 0; i < 3; i++ {
		if _, err := fresh.Get(t.Context()); err == nil {
			t.Fatal("a refused relay got a certificate")
		}
	}
	if n := reqs.Load() - before; n != 1 {
		t.Fatalf("a relay with no certificate asked %d times in a minute (want 1)", n)
	}
}

// --- consolidated from gap1067_restore_test.go ---

// GAP-1067 (live, e1): a template's relay warms its certificate in the
// golden snapshot, where it has no egress, so that request fails. An actor
// restored from the snapshot is a new actor (a new UID) seconds later on
// the relay's clock. Its first handshake must ask the gateway at once: the
// GAP-0960 wait after a failure is for the actor that failed, or every
// attach in the first minute of a restored actor fails with
// "tls: internal error" and run removes the agent as unreachable.
func TestGAP1067RestoredActorAsksAtOnce(t *testing.T) {
	c, k, err := relaytls.GenerateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := relaytls.LoadCA(c, k)
	if err != nil {
		t.Fatal(err)
	}
	var uid atomic.Value
	uid.Store("aaaa-0001")
	var egress atomic.Bool
	var reqs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		if !egress.Load() {
			http.Error(w, "no egress in the snapshot", http.StatusServiceUnavailable)
			return
		}
		var in CertRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		der, _ := base64.StdEncoding.DecodeString(in.CSR)
		p, err := ca.Sign(der, uid.Load().(string), time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(CertResponse{Cert: string(p)})
	}))
	t.Cleanup(srv.Close)
	now := time.Now()
	cs := &CertSource{URL: srv.URL, Client: srv.Client(), Now: func() time.Time { return now }, Self: func() (Identity, error) {
		return Identity{Atespace: "s", Name: "a", UID: uid.Load().(string)}, nil
	}}
	if err := cs.Warm(t.Context()); err == nil {
		t.Fatal("the snapshot's warm-up got a certificate without egress")
	}
	// Restored: a new actor, egress written, 5 s later on the relay's clock.
	uid.Store("bbbb-0002")
	egress.Store(true)
	now = now.Add(5 * time.Second)
	got, err := cs.Get(t.Context())
	if err != nil {
		t.Fatalf("first handshake of the restored actor: %v", err)
	}
	if want := "uid.bbbb-0002" + relaytls.SANSuffix; len(got.Leaf.DNSNames) != 1 || got.Leaf.DNSNames[0] != want {
		t.Fatalf("served %v, want %s", got.Leaf.DNSNames, want)
	}
	// The same actor failing still waits (GAP-0960 is kept).
	egress.Store(false)
	uid.Store("cccc-0003")
	now = now.Add(time.Second)
	_, _ = cs.Get(t.Context())
	n := reqs.Load()
	for i := 0; i < 5; i++ {
		_, _ = cs.Get(t.Context())
	}
	if reqs.Load() != n {
		t.Fatalf("a failing actor asked %d more times within a minute", reqs.Load()-n)
	}
}

// --- consolidated from gap1765_poll_test.go ---

// Long-poll: the relay writes the keys to the agent, the attachment ends
// (GET 410) and the POST's 204 arrives after that. The keys did arrive, so
// they must not be reported unsent ("type them again").
func TestPollKeysDeliveredBeforeTheEndAreNotReportedUnsent(t *testing.T) {
	var delivered atomic.Value
	gone := make(chan struct{})
	var once sync.Once
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/poll"):
			_, _ = w.Write([]byte(`{"id":"p1"}`))
		case r.Method == http.MethodGet:
			if gets.Add(1) == 1 {
				w.Header().Set("X-Dcrelay-Cursor", "1")
				_, _ = w.Write(AppendStream(nil, EncodeControl(Control{Type: CtlHello, Version: Version, Session: "s1"})))
				return
			}
			select {
			case <-gone:
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusGone)
		case r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			delivered.Store(len(b))
			once.Do(func() { close(gone) })
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { time.Sleep(100 * time.Millisecond); _, _ = pw.Write([]byte("LOSE\r")) }()
	var unsent atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := Attach(ctx, pr, io.Discard, AttachOptions{BaseURL: srv.URL, Token: "t", LongPoll: true, FlatRoutes: true,
		OnUnsent: func(b []byte) { unsent.Add(int64(len(b))) }})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // a late count would land here
	t.Logf("delivered=%v Sent=%d unsent=%d", delivered.Load() != nil, res.Sent, unsent.Load())
	if delivered.Load() != nil && unsent.Load() != 0 {
		t.Fatalf("the relay wrote the keys to the agent but %d were reported unsent (launcher says type them again)", unsent.Load())
	}
	// Each key is in Sent or reported unsent, never neither.
	if got := res.Sent + unsent.Load(); got != int64(len("LOSE\r")) {
		t.Fatalf("Sent %d + unsent %d = %d, want %d", res.Sent, unsent.Load(), got, len("LOSE\r"))
	}
}

// --- consolidated from gap1765_test.go ---

// lateWrites is a connection whose writes after the handshake reach the
// peer at once but return late, as when the writing goroutine is not
// scheduled back right after the write.
type lateWrites struct {
	net.Conn
	n atomic.Int32
}

func (c *lateWrites) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.n.Add(1) > 1 {
		time.Sleep(300 * time.Millisecond)
	}
	return n, err
}

// GAP-1765: keys the relay got just before it dropped the connection are in
// Sent even when the attachment ends before the write that carried them has
// returned. Sent was read without waiting for that write, so the launcher
// never said those keys may not have reached the agent.
func TestSentCountsAWriteThatReturnsAfterTheDrop(t *testing.T) {
	up := websocket.Upgrader{Subprotocols: []string{Subprotocol}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.WriteMessage(websocket.BinaryMessage, EncodeControl(Control{Type: CtlHello, Version: Version, Session: "s1"}))
		// The first DATA frame drops the connection, as a suspend does.
		_, _, _ = c.ReadMessage()
	}))
	defer srv.Close()
	d := &websocket.Dialer{HandshakeTimeout: 5 * time.Second, NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var nd net.Dialer
		c, err := nd.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &lateWrites{Conn: c}, nil
	}}
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { _, _ = pw.Write([]byte("LOSE\r")) }()
	var unsent atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := Attach(ctx, pr, io.Discard, AttachOptions{BaseURL: srv.URL, Token: "t", Dialer: d,
		OnUnsent: func(b []byte) { unsent.Add(int64(len(b))) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 5 || unsent.Load() != 0 {
		t.Fatalf("Sent %d, unsent %d; want 5 sent and none unsent", res.Sent, unsent.Load())
	}
}

// --- consolidated from gap1771_test.go ---

// A long-poll write the relay read whole, then the connection failed before
// its answer, on a live attachment: the relay may have handed the keys to the
// agent, so they count in Sent (the next hello's Received settles it) and are
// not reported unsent; before, a network error reported them unsent even when
// the relay had written them (the user typed them twice).
func TestGAP1771PollWriteWithNoAnswerCountsSent(t *testing.T) {
	var delivered atomic.Int64
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/poll"):
			_, _ = w.Write([]byte(`{"id":"p1"}`))
		case r.Method == http.MethodGet:
			if gets.Add(1) == 1 {
				w.Header().Set("X-Dcrelay-Cursor", "1")
				_, _ = w.Write(AppendStream(nil, EncodeControl(Control{Type: CtlHello, Version: Version, Session: "s1"})))
				return
			}
			<-r.Context().Done()
		case r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			frames, _ := SplitStream(b)
			for _, f := range frames {
				if typ, p, err := Decode(f); err == nil && typ == FrameData {
					delivered.Add(int64(len(p)))
				}
			}
			// The keys reached the agent; the connection drops before the 204.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { time.Sleep(100 * time.Millisecond); _, _ = pw.Write([]byte("keys\r")) }()
	var unsent atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := Attach(ctx, pr, io.Discard, AttachOptions{BaseURL: srv.URL, Token: "t", LongPoll: true, FlatRoutes: true,
		OnUnsent: func(b []byte) { unsent.Add(int64(len(b))) }})
	if err != nil {
		t.Fatal(err)
	}
	if delivered.Load() != int64(len("keys\r")) {
		t.Fatalf("the relay got %d key bytes, want %d", delivered.Load(), len("keys\r"))
	}
	if unsent.Load() != 0 || res.Sent != int64(len("keys\r")) {
		t.Fatalf("the relay wrote the keys to the agent, but Sent=%d unsent=%d (want Sent=%d, unsent=0: the launcher says type them again)",
			res.Sent, unsent.Load(), len("keys\r"))
	}
}

// A chunk the input pump hands over after the end of the attachment stopped
// the writes (stopSends) but before settle: no byte leaves, so it is
// reported unsent; before, the cut write counted it in Sent (client.go
// sendCtx.Err() after do). A write with no connection is unsent too.
func TestGAP1771PollWriteAfterTheEndIsUnsent(t *testing.T) {
	sendCtx, stop := context.WithCancel(context.Background())
	stop()
	posts := 0
	post := func(context.Context) (*http.Response, error) { posts++; return nil, context.Canceled }
	var sent sendCount
	var unsent int
	o := AttachOptions{OnUnsent: func(b []byte) { unsent += len(b) }}
	err := o.tracked(&sent, func([]byte) error { return pollWrite(context.Background(), sendCtx, post) })([]byte("keys\r"))
	if err == nil || posts != 0 || sent.settle() != 0 || unsent != len("keys\r") {
		t.Fatalf("after the end: err=%v posts=%d Sent=%d unsent=%d, want an error, no post, Sent 0, unsent %d", err, posts, sent.n, unsent, len("keys\r"))
	}
	// Refused before any connection (no GotConn): nothing reached the relay.
	live := context.Background()
	if err := pollWrite(live, live, func(context.Context) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }); err == nil || err == errWriteUnanswered {
		t.Fatalf("a write with no connection: %v, want its own error (reported unsent)", err)
	}
}

// --- consolidated from gap2155_test.go ---

// rel-1-0-10:GAP-2155 (P4, CHK-OPUS on GAP-1771): net/http retries a POST
// once when its first attempt on a reused connection wrote nothing. When
// that attempt's request write failed and the retry wrote it whole, then
// got no answer, the first attempt's failure decided: the chunk was
// reported unsent though the relay may have handed it to the agent (the
// user types it twice). Each attempt is judged on its own: the last one
// decides.
func TestGAP2155PollWriteRetriedAttemptDecides(t *testing.T) {
	live := context.Background()
	noAnswer := errors.New("connection reset with no answer")
	attempts := func(writes ...error) func(context.Context) (*http.Response, error) {
		return func(ctx context.Context) (*http.Response, error) {
			tr := httptrace.ContextClientTrace(ctx)
			for _, w := range writes {
				tr.GotConn(httptrace.GotConnInfo{Reused: true})
				tr.WroteRequest(httptrace.WroteRequestInfo{Err: w})
			}
			return nil, noAnswer
		}
	}
	// First attempt's write failed, the retry wrote whole: unanswered (Sent).
	if err := pollWrite(live, live, attempts(errors.New("write: broken pipe"), nil)); !errors.Is(err, errWriteUnanswered) {
		t.Fatalf("retried write that went out whole, no answer: %v, want errWriteUnanswered (counted in Sent)", err)
	}
	// The last attempt's write failed: nothing whole reached the relay (unsent).
	if err := pollWrite(live, live, attempts(nil, errors.New("write: broken pipe"))); err != noAnswer {
		t.Fatalf("last attempt's write failed: %v, want its own error (reported unsent)", err)
	}
}

// --- consolidated from session_expiry_gap0569_test.go ---

// GAP-0569: the actor relay accepted a session token for 60 s after its exp
// (the skew applied to exp). It now refuses a token from the second it
// expires; the skew stays on nbf, for a gateway whose clock runs ahead of
// the actor's.
func TestRelayRefusesASessionTokenTheSecondItExpiresGAP0569(t *testing.T) {
	v, ec, _ := testVerifier(t)
	now := time.Unix(1_800_000_000, 0)
	v.Now = func() time.Time { return now }
	at := func(exp time.Duration) string {
		return ec.token(t, claims(now, func(c map[string]any) {
			c["iat"], c["nbf"], c["exp"] = now.Add(-time.Minute).Unix(), now.Add(-time.Minute).Unix(), now.Add(exp).Unix()
		}), TokenType)
	}
	if _, err := v.VerifyToken(at(time.Second)); err != nil {
		t.Fatalf("a session token 1 s before its exp was refused: %v", err)
	}
	for _, d := range []time.Duration{0, -time.Second, -30 * time.Second} {
		if _, err := v.VerifyToken(at(d)); err == nil || err.Error() != "session token expired" {
			t.Fatalf("exp %v from now: %v, want session token expired", d, err)
		}
	}
	// nbf 30 s ahead (the gateway's clock ahead of the actor's): accepted.
	tok := ec.token(t, claims(now, func(c map[string]any) { c["nbf"] = now.Add(30 * time.Second).Unix() }), TokenType)
	if _, err := v.VerifyToken(tok); err != nil {
		t.Fatalf("nbf inside the skew was refused: %v", err)
	}
}

// --- consolidated from verify_url_gap0435_test.go ---

// GAP-0435: a relay with session keys and no verify_url checked only the
// token's signature and actor, never that its person owns the agent. It
// now refuses to start; with verify_url it starts and asks the gateway.
func TestRelaySessionKeysNeedVerifyURLGAP0435(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	p := filepath.Join(t.TempDir(), "k.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := kit.DefaultConfig()
	cfg.Relay.SessionKeys = map[string]string{"k1": p}
	cfg.Relay.SessionIssuer = "https://defenseclaw-admin"
	if _, err := NewVerifier(cfg); err == nil || !strings.Contains(err.Error(), "relay.verify_url") {
		t.Fatalf("a relay with session keys and no verify_url started: %v", err)
	}

	cfg.Relay.VerifyURL = kit.RelayVerifyURL(cfg.GatewayURL)
	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatalf("a relay with session keys and verify_url did not start: %v", err)
	}
	cv, ok := v.(*CheckedVerifier)
	if !ok || cv.Keys == nil || cv.Gateway == nil || cv.Gateway.URL != cfg.Relay.VerifyURL {
		t.Fatalf("verifier %T, want the keys, then the gateway at %s", v, cfg.Relay.VerifyURL)
	}

	// verify_url alone: the gateway check.
	cfg.Relay.SessionKeys, cfg.Relay.SessionIssuer = nil, ""
	v, err = NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.(*GatewayVerifier); !ok {
		t.Fatalf("verifier %T, want the gateway check", v)
	}
}

// With both, a token must pass the keys and the gateway: the gateway's
// refusal of a token for another person (session_not_owner) wins over a
// good signature, and a token the keys refuse never reaches the gateway.
func TestCheckedVerifierAsksTheGatewayGAP0435(t *testing.T) {
	kv, ec, _ := testVerifier(t)
	var calls atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if code := int(status.Load()); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"person":"alice@example.test","actor":"` + self.Atespace + "/" + self.Name + `","actor_uid":"` + self.UID + `"}`))
	}))
	defer srv.Close()
	v := &CheckedVerifier{Keys: kv, Gateway: &GatewayVerifier{URL: srv.URL, Client: srv.Client()}}
	req := func(tok string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}
	good := ec.token(t, claims(time.Now(), nil), TokenType)

	s, err := v.Verify(context.Background(), req(good))
	if err != nil || s.Person != "alice@example.test" || calls.Load() != 1 {
		t.Fatalf("a good token the gateway accepts: %+v %v (gateway calls %d)", s, err, calls.Load())
	}

	status.Store(http.StatusForbidden)
	if _, err := v.Verify(context.Background(), req(good)); err == nil {
		t.Fatal("a token the gateway refuses (not the owner) was accepted on its signature")
	}

	before := calls.Load()
	other := ec.token(t, claims(time.Now(), func(c map[string]any) { c["iss"] = "https://elsewhere" }), TokenType)
	if _, err := v.Verify(context.Background(), req(other)); err == nil {
		t.Fatal("a token the keys refuse was accepted")
	}
	if calls.Load() != before {
		t.Fatal("a token the keys refuse reached the gateway")
	}
}
