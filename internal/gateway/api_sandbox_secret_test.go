// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

var testBoxHelperBearer = boxHelperTokenPrefix + strings.Repeat("A", 43)
var testOtherBoxHelperBearer = boxHelperTokenPrefix + strings.Repeat("B", 42) + "A"
var testBindingBearer = "dcsb_" + strings.Repeat("A", 43)

type fakeBoxSecretResolver struct {
	live    bool
	audit   int
	auditID string
	fail    bool
	name    string
}

func (f *fakeBoxSecretResolver) ResolveBoxSecret(ctx context.Context, token, id, name string) (string, bool, error) {
	wantName := f.name
	if wantName == "" {
		wantName = "ANTHROPIC_API_KEY"
	}
	if !f.live || !constantTimeStringMatch(token, testBoxHelperBearer) || id != "bx-0123456789ab" || name != wantName {
		return "", false, nil
	}
	if f.fail {
		return "", false, errors.New("audit sink unavailable")
	}
	f.audit++
	f.auditID = RequestIDFromContext(ctx)
	return "fixture-value", true, nil
}

func TestBoxSuccessfulSecretLookupMintsServerCorrelationID(t *testing.T) {
	api, handler := sandboxTestAPI(t, nil, true)
	resolver := &fakeBoxSecretResolver{live: true}
	api.SetBoxSecretResolver(resolver)
	for _, header := range clientRequestIDHeaders {
		t.Run(header, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet,
				"http://127.0.0.1:18970"+sandboxapi.PathSecret+"?id=bx-0123456789ab&name=ANTHROPIC_API_KEY", nil)
			r.RemoteAddr = "127.0.0.1:50123"
			r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
			r.Header.Set(header, "ordinary-correlation")
			w := httptest.NewRecorder()
			apiRequestIDMiddleware(handler, "test-token").ServeHTTP(w, r)
			id := w.Header().Get(RequestIDHeader)
			if w.Code != http.StatusOK || w.Body.String() != "fixture-value" || id == "" ||
				id == "ordinary-correlation" || resolver.auditID != id {
				t.Fatalf("secret lookup status=%d id_minted=%t audit_id_matches=%t",
					w.Code, id != "" && id != "ordinary-correlation", resolver.auditID == id)
			}
			// The path rule also covers a refused secret request whose bearer
			// does not itself have helper-token shape. Its auth-failure audit ID
			// must remain server-owned.
			refused := httptest.NewRequest(http.MethodGet, r.URL.String(), nil)
			refused.RemoteAddr = "127.0.0.1:50123"
			refused.Header.Set("Authorization", "Bearer unrelated")
			refused.Header.Set(header, "ordinary-correlation")
			refusedAnswer := httptest.NewRecorder()
			apiRequestIDMiddleware(handler, "test-token").ServeHTTP(refusedAnswer, refused)
			refusedID := refusedAnswer.Header().Get(RequestIDHeader)
			if refusedAnswer.Code != http.StatusNotFound || refusedID == "" || refusedID == "ordinary-correlation" {
				t.Fatalf("refused secret request kept client correlation: status=%d id_minted=%t",
					refusedAnswer.Code, refusedID != "" && refusedID != "ordinary-correlation")
			}
			ordinary := httptest.NewRequest(http.MethodGet, sandboxapi.PathStatus, nil)
			ordinary.Header.Set("Authorization", "Bearer test-token")
			ordinary.Header.Set(header, "ordinary-correlation")
			ordinaryAnswer := httptest.NewRecorder()
			apiRequestIDMiddleware(handler, "test-token").ServeHTTP(ordinaryAnswer, ordinary)
			if ordinaryAnswer.Code != http.StatusOK || ordinaryAnswer.Header().Get(RequestIDHeader) != "ordinary-correlation" {
				t.Fatalf("ordinary main API correlation changed: status=%d", ordinaryAnswer.Code)
			}
		})
	}
}

func TestBoxSecretRouteAllowsBenignPrefixedNameButRejectsTokenAsName(t *testing.T) {
	api, handler := sandboxTestAPI(t, nil, true)
	resolver := &fakeBoxSecretResolver{live: true, name: "dcbx_note"}
	api.SetBoxSecretResolver(resolver)
	request := func(name string) *http.Request {
		r := httptest.NewRequest(http.MethodGet,
			sandboxapi.PathSecret+"?id=bx-0123456789ab&name="+name, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
		return r
	}
	good := httptest.NewRecorder()
	handler.ServeHTTP(good, request("dcbx_note"))
	if good.Code != http.StatusOK || good.Body.String() != "fixture-value" || resolver.audit != 1 {
		t.Fatalf("benign prefixed name: status=%d audited=%d", good.Code, resolver.audit)
	}
	resolver.name = "dcbx_" + strings.Repeat("A", 43)
	bad := httptest.NewRecorder()
	handler.ServeHTTP(bad, request(resolver.name))
	if bad.Code != http.StatusNotFound || strings.Contains(bad.Body.String(), "fixture-value") || resolver.audit != 1 {
		t.Fatalf("canonical helper token in query: status=%d audited=%d", bad.Code, resolver.audit)
	}
}

func TestBoxSecretRouteUsesOnlyLiveScopedLocalHelper(t *testing.T) {
	api, handler := sandboxTestAPI(t, nil, true)
	resolver := &fakeBoxSecretResolver{live: true}
	api.SetBoxSecretResolver(resolver)
	path := sandboxapi.PathSecret + "?id=bx-0123456789ab&name=ANTHROPIC_API_KEY"
	request := func(token, remote string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	for _, tc := range []struct {
		name string
		req  *http.Request
		want int
	}{
		{"valid", request(testBoxHelperBearer, "127.0.0.1:1234"), http.StatusOK},
		{"wrong bearer", request(testOtherBoxHelperBearer, "127.0.0.1:1234"), http.StatusNotFound},
		{"wrong id", request(testBoxHelperBearer, "127.0.0.1:1234"), http.StatusNotFound},
		{"master token", request("test-token", "127.0.0.1:1234"), http.StatusNotFound},
		{"helper and master", request(testBoxHelperBearer, "127.0.0.1:1234"), http.StatusNotFound},
		{"helper and binding", request(testBoxHelperBearer, "127.0.0.1:1234"), http.StatusNotFound},
		{"helper and route credential", request(testBoxHelperBearer, "127.0.0.1:1234"), http.StatusNotFound},
		{"nonlocal", request(testBoxHelperBearer, "192.0.2.3:1234"), http.StatusNotFound},
		{"wrong name", request(testBoxHelperBearer, "127.0.0.1:1234"), http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "wrong name" {
				tc.req.URL.RawQuery = "id=bx-0123456789ab&name=OPENAI_API_KEY"
			} else if tc.name == "wrong id" {
				tc.req.URL.RawQuery = "id=bx-ffffffffffff&name=ANTHROPIC_API_KEY"
			} else if tc.name == "helper and master" {
				tc.req.Header.Set("X-DC-Auth", "test-token")
			} else if tc.name == "helper and binding" {
				tc.req.Header.Set("X-Other", testBindingBearer)
			} else if tc.name == "helper and route credential" {
				tc.req.Header.Set(routeTokenHeader, "route-fixture")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, tc.req)
			if w.Code != tc.want || strings.Contains(w.Body.String(), "fixture-value") != (tc.want == http.StatusOK) {
				t.Fatalf("status=%d body has value=%t, want status=%d", w.Code, strings.Contains(w.Body.String(), "fixture-value"), tc.want)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("secret answer must not be cached")
			}
		})
	}
	api.scannerCfg.Gateway.Token = testBoxHelperBearer
	masterAlias := httptest.NewRecorder()
	handler.ServeHTTP(masterAlias, request(testBoxHelperBearer, "127.0.0.1:1234"))
	api.scannerCfg.Gateway.Token = "test-token"
	if masterAlias.Code != http.StatusNotFound || strings.Contains(masterAlias.Body.String(), "fixture-value") {
		t.Fatal("gateway master token was accepted as a Box helper")
	}
	if resolver.audit != 1 {
		t.Fatalf("audited answers=%d, want 1", resolver.audit)
	}
	resolver.live = false
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request(testBoxHelperBearer, "127.0.0.1:1234"))
	if w.Code != http.StatusNotFound || resolver.audit != 1 {
		t.Fatalf("revoked token answered: status=%d audit=%d", w.Code, resolver.audit)
	}
	resolver.live, resolver.fail = true, true
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, request(testBoxHelperBearer, "127.0.0.1:1234"))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "fixture-value") {
		t.Fatalf("audit failure answered: status=%d", w.Code)
	}
	api.SetBoxSecretResolver(nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, request(testBoxHelperBearer, "127.0.0.1:1234"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("detached resolver answered: status=%d", w.Code)
	}
}

func TestBoxHelperBearerIsRefusedOutsideSecretRoute(t *testing.T) {
	_, handler := sandboxTestAPI(t, nil, true)
	for _, path := range []string{"/health", sandboxapi.PathStatus, sandboxapi.PathSandboxes} {
		for _, pairedMaster := range []bool{false, true} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
			if pairedMaster {
				r.Header.Set("X-DC-Auth", "test-token")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("%s paired=%t: status=%d", path, pairedMaster, w.Code)
			}
		}
	}
	r := httptest.NewRequest(http.MethodGet, sandboxapi.PathStatus, nil)
	r.Header.Set("Authorization", "Bearer test-token")
	r.Header.Set("X-DC-Auth", testBoxHelperBearer)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("helper in secondary slot was accepted: status=%d", w.Code)
	}
}

func TestBoxHelperCredentialIsRejectedBesideIngressBearer(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/hooks", nil)
	r.Header.Set("Authorization", "Bearer dcsb_fixture")
	r.Header.Set("X-DC-Auth", testBoxHelperBearer)
	if !sandboxCredentialOutsideAuthorization(r) {
		t.Fatal("helper token beside ingress bearer must be rejected")
	}
	r.Header.Del("X-DC-Auth")
	r.URL.RawQuery = "name=%64%63%62%78%5f" + strings.TrimPrefix(testBoxHelperBearer, boxHelperTokenPrefix)
	if !sandboxCredentialOutsideAuthorization(r) {
		t.Fatal("encoded helper token in ingress query must be rejected")
	}
}

func TestBoxHelperBearerCannotReachRouteOnlyDispatch(t *testing.T) {
	called := 0
	handler := routeOnlyDispatch(func() *routeOnlyServer {
		called++
		return nil
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	for _, pairedMaster := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodPost, "/r/claudecode/v1/messages", nil)
		r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
		if pairedMaster {
			r.Header.Set("X-DC-Auth", "test-token")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || called != 1 {
			t.Fatalf("paired=%t: status=%d routeOnlyCalled=%d", pairedMaster, w.Code, called)
		}
		called = 0
	}
	ordinary := httptest.NewRequest(http.MethodPost, "/r/claudecode/v1/messages", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, ordinary)
	if w.Code != http.StatusNotFound || called != 1 {
		t.Fatalf("ordinary route-only flow changed: status=%d routeOnlyCalled=%d", w.Code, called)
	}
}

func TestBoxHelperBearerCannotUseConfiguredRouteOnlyCredential(t *testing.T) {
	f := newRouteOnlyFixture(t)
	path := "/r/claudecode/v1/messages"
	baseline := f.post(t, path, messagesBody("hi"), nil)
	if baseline.Code != http.StatusOK {
		t.Fatalf("ordinary route-only twin status=%d", baseline.Code)
	}
	hits := atomic.LoadInt32(&f.origHits)
	if hits == 0 {
		t.Fatal("ordinary route-only twin did not reach its upstream")
	}
	for _, tc := range []struct {
		name string
		mut  func(*http.Request)
	}{
		{"helper authorization", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer) }},
		{"helper secondary", func(r *http.Request) { r.Header.Set("X-DC-Auth", testBoxHelperBearer) }},
		{"helper and master", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
			r.Header.Set("X-DC-Auth", "test-token")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.post(t, path, messagesBody("hi"), tc.mut)
			if rec.Code != http.StatusUnauthorized || atomic.LoadInt32(&f.origHits) != hits {
				t.Fatalf("status=%d upstreamHits=%d, want 401 and %d hits", rec.Code, atomic.LoadInt32(&f.origHits), hits)
			}
		})
	}
	// A configured master token may happen to start with the helper prefix.
	// The route-only token remains the route's authentication, and this
	// otherwise ordinary request must retain its preexisting behavior.
	f.cfg.Gateway.Token = "dcbx_" + strings.Repeat("A", 43)
	ordinaryMaster := f.post(t, path, messagesBody("hi"), func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+f.cfg.Gateway.Token)
	})
	if ordinaryMaster.Code != http.StatusOK || atomic.LoadInt32(&f.origHits) != hits+1 {
		t.Fatalf("route-only master-prefix twin: status=%d upstreamHits=%d", ordinaryMaster.Code, atomic.LoadInt32(&f.origHits))
	}
}

func TestRouteOnlyRejectsBindingBearerPairedWithValidRouteCredential(t *testing.T) {
	f := newRouteOnlyFixture(t)
	path := "/r/claudecode/v1/messages"
	ordinary := f.post(t, path, messagesBody("hi"), nil)
	if ordinary.Code != http.StatusOK {
		t.Fatalf("ordinary route-only twin status=%d", ordinary.Code)
	}
	hits := atomic.LoadInt32(&f.origHits)
	if hits == 0 {
		t.Fatal("ordinary route-only twin did not reach its upstream")
	}
	bad := f.post(t, path, messagesBody("hi"), func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+testBindingBearer)
	})
	if bad.Code != http.StatusUnauthorized || atomic.LoadInt32(&f.origHits) != hits {
		t.Fatalf("binding bearer with valid route credential: status=%d upstreamHits=%d, want 401 and %d hits", bad.Code, atomic.LoadInt32(&f.origHits), hits)
	}
	f.cfg.Gateway.Token = testBindingBearer
	masterTwin := f.post(t, path, messagesBody("hi"), func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+f.cfg.Gateway.Token)
	})
	if masterTwin.Code != http.StatusOK || atomic.LoadInt32(&f.origHits) != hits+1 {
		t.Fatalf("configured master-prefix twin: status=%d upstreamHits=%d", masterTwin.Code, atomic.LoadInt32(&f.origHits))
	}
}

func TestBoxHelperInClientRequestIDIsNotEchoedOrUsedForAuditContext(t *testing.T) {
	_, apiHandler := sandboxTestAPI(t, nil, true)
	route := newRouteOnlyFixture(t)
	for _, tc := range []struct {
		name     string
		method   string
		path     string
		idHeader string
		handler  http.Handler
		prepare  func(*http.Request)
		want     int
	}{
		{"ordinary", http.MethodGet, sandboxapi.PathStatus, RequestIDHeader, apiHandler, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer test-token")
		}, http.StatusUnauthorized},
		{"secret", http.MethodGet, sandboxapi.PathSecret + "?id=bx-0123456789ab&name=ANTHROPIC_API_KEY", "X-Request-Id", apiHandler, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
		}, http.StatusNotFound},
		{"route-only", http.MethodPost, "/r/claudecode/v1/messages", "X-Correlation-Id", routeOnlyDispatch(func() *routeOnlyServer { return route.srv }, http.NotFoundHandler()), func(r *http.Request) {
			r.Header.Set(routeTokenHeader, route.token)
			r.Header.Set("Content-Type", "application/json")
		}, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var contextID string
			capture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				contextID = RequestIDFromContext(r.Context())
				tc.handler.ServeHTTP(w, r)
			})
			r := httptest.NewRequest(tc.method, "http://127.0.0.1:18970"+tc.path, nil)
			r.RemoteAddr = "127.0.0.1:50123"
			tc.prepare(r)
			r.Header.Set(tc.idHeader, testBoxHelperBearer)
			w := httptest.NewRecorder()
			apiRequestIDMiddleware(capture, "").ServeHTTP(w, r)
			if w.Code != tc.want || contextID == "" ||
				strings.Contains(w.Header().Get(RequestIDHeader), testBoxHelperBearer) ||
				strings.Contains(contextID, testBoxHelperBearer) ||
				strings.Contains(w.Body.String(), testBoxHelperBearer) {
				t.Fatalf("status=%d response/context exposed a helper credential=%t", w.Code,
					strings.Contains(w.Header().Get(RequestIDHeader)+contextID+w.Body.String(), testBoxHelperBearer))
			}
			clean := httptest.NewRequest(http.MethodGet, "/health", nil)
			clean.Header.Set(tc.idHeader, "ordinary-correlation")
			contextID = ""
			cleanAnswer := httptest.NewRecorder()
			apiRequestIDMiddleware(capture, "").ServeHTTP(cleanAnswer, clean)
			if contextID != "ordinary-correlation" ||
				cleanAnswer.Header().Get(RequestIDHeader) != "ordinary-correlation" {
				t.Fatal("recognized benign correlation ID changed")
			}
		})
	}
}

func TestSandboxBindingInClientRequestIDCannotBypassMainAuth(t *testing.T) {
	_, apiHandler := sandboxTestAPI(t, nil, true)
	route := newRouteOnlyFixture(t)
	body, err := json.Marshal(messagesBody("hi"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		handler http.Handler
		method  string
		path    string
	}{
		{"ordinary", apiHandler, http.MethodGet, sandboxapi.PathStatus},
		{"route-only", routeOnlyDispatch(func() *routeOnlyServer { return route.srv }, http.NotFoundHandler()), http.MethodPost, "/r/claudecode/v1/messages"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			makeRequest := func(id string) *http.Request {
				r := httptest.NewRequest(tc.method, "http://127.0.0.1:18970"+tc.path, strings.NewReader(string(body)))
				r.RemoteAddr = "127.0.0.1:50123"
				r.Header.Set("X-Request-ID", id)
				if tc.name == "ordinary" {
					r.Header.Set("Authorization", "Bearer test-token")
				} else {
					r.Header.Set(routeTokenHeader, route.token)
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("X-Api-Key", "sk-ant-agent")
					r.Header.Set("Anthropic-Version", "2023-06-01")
				}
				return r
			}
			bad := httptest.NewRecorder()
			apiRequestIDMiddleware(tc.handler, "test-token").ServeHTTP(bad, makeRequest(testBindingBearer))
			if bad.Code != http.StatusUnauthorized ||
				strings.Contains(bad.Header().Get(RequestIDHeader)+bad.Body.String(), testBindingBearer) {
				t.Fatalf("binding in client ID: status=%d value echoed=%t", bad.Code,
					strings.Contains(bad.Header().Get(RequestIDHeader)+bad.Body.String(), testBindingBearer))
			}
			clean := httptest.NewRecorder()
			apiRequestIDMiddleware(tc.handler, "test-token").ServeHTTP(clean, makeRequest("ordinary-correlation"))
			if clean.Code != http.StatusOK || clean.Header().Get(RequestIDHeader) != "ordinary-correlation" {
				t.Fatalf("ordinary client-ID twin: status=%d id=%q", clean.Code, clean.Header().Get(RequestIDHeader))
			}
			prefixText := makeRequest("ordinary-correlation")
			prefixText.Header.Set("X-Note", "dcsb_note")
			prefixAnswer := httptest.NewRecorder()
			apiRequestIDMiddleware(tc.handler, "test-token").ServeHTTP(prefixAnswer, prefixText)
			if prefixAnswer.Code != http.StatusOK {
				t.Fatalf("ordinary binding-prefix text was blocked: status=%d", prefixAnswer.Code)
			}
			paired := makeRequest("ordinary-correlation")
			paired.Header.Set("X-Note", testBindingBearer)
			pairedAnswer := httptest.NewRecorder()
			apiRequestIDMiddleware(tc.handler, "test-token").ServeHTTP(pairedAnswer, paired)
			if pairedAnswer.Code != http.StatusUnauthorized {
				t.Fatalf("canonical binding in auxiliary header was accepted: status=%d", pairedAnswer.Code)
			}
		})
	}
}

func TestBoxHelperEncodedInAuxiliaryHeaderIsRejected(t *testing.T) {
	_, handler := sandboxTestAPI(t, nil, true)
	for _, tc := range []struct {
		name   string
		value  string
		status int
	}{
		{"helper", testBoxHelperBearer, http.StatusUnauthorized},
		{"ordinary", "ordinary-note", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, sandboxapi.PathStatus, nil)
			r.Header.Set("Authorization", "Bearer test-token")
			r.Header.Set("X-Note", "Basic\t"+base64.StdEncoding.EncodeToString([]byte(tc.value)))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("Basic tab credential case: status=%d, want %d", w.Code, tc.status)
			}
		})
	}
}

func TestBoxHelperScanKeepsMasterPrefixAndRejectsCanonicalHeaderNames(t *testing.T) {
	api, handler := sandboxTestAPI(t, nil, true)
	for _, token := range []string{"dcbx_user-master", "dcbx_" + strings.Repeat("A", 43)} {
		api.scannerCfg.Gateway.Token = token
		for _, slot := range []string{"Authorization", "X-DefenseClaw-Token", "X-DC-Auth"} {
			r := httptest.NewRequest(http.MethodGet, sandboxapi.PathStatus, nil)
			value := token
			if slot != "X-DefenseClaw-Token" {
				value = "Bearer " + token
			}
			r.Header.Set(slot, value)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("valid master with helper-like prefix in %s was blocked: status=%d", slot, w.Code)
			}
			r.Header.Set("X-Other", testOtherBoxHelperBearer)
			w = httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("paired helper beside master in %s was accepted: status=%d", slot, w.Code)
			}
		}
	}
	api.scannerCfg.Gateway.Token = "test-token"
	for _, name := range []string{"X-Ordinary-Note", testBoxHelperBearer} {
		r := httptest.NewRequest(http.MethodGet, sandboxapi.PathStatus, nil)
		r.Header.Set("Authorization", "Bearer test-token")
		r.Header.Set(name, "fixture")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		want := http.StatusOK
		if name == testBoxHelperBearer {
			want = http.StatusUnauthorized
		}
		if w.Code != want {
			t.Fatalf("header %s: status=%d, want %d", name, w.Code, want)
		}
	}
	api.SetBoxSecretResolver(&fakeBoxSecretResolver{live: true})
	r := httptest.NewRequest(http.MethodGet, sandboxapi.PathSecret+"?id=bx-0123456789ab&name=ANTHROPIC_API_KEY", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Authorization", "Bearer "+testBoxHelperBearer)
	r.Header.Set(testBoxHelperBearer, "fixture")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "fixture-value") {
		t.Fatalf("helper credential in canonicalized header name was accepted: status=%d", w.Code)
	}
}
