// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	testDeliveryOfferPath   = "/fixture/directives"
	testDeliveryReceiptPath = "/fixture/publication-receipt"
	testCMIDBearer          = "synthetic-test-cmid"
)

func TestDeliverySyncPublishesAndReplaysMatchingReceipt(t *testing.T) {
	enrollment := Enrollment{TenantID: "71541ec1-6ab6-4f73-a712-f00cb917341f", CMID: "demo-endpoint-1"}
	engage := testVerifiedDirective(enrollment, "codex", 1, true)
	release := testVerifiedDirective(enrollment, "codex", 2, false)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signedOffer := func(directive Directive) []byte {
		payload := deliveryTestPayload(t, enrollment.CMID, directive)
		return deliveryTestOfferSet(t, deliveryTestOffer(t, payload, ed25519.Sign(private, payload)))
	}
	engageBody, releaseBody := signedOffer(engage), signedOffer(release)
	var mu sync.Mutex
	current := engageBody
	var reports []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if req.Header.Get("Authorization") != "Bearer "+testCMIDBearer || req.URL.RawQuery != "" {
			t.Error("missing enrollment bearer or unexpected query")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case req.Method == http.MethodGet && req.URL.Path == testDeliveryOfferPath:
			if req.Header.Get("Accept") != "application/json" {
				t.Error("poll did not accept JSON")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(current)
		case req.Method == http.MethodPost && req.URL.Path == testDeliveryReceiptPath:
			if req.Header.Get("Content-Type") != "application/json" {
				t.Error("receipt was not sent as JSON")
			}
			raw, err := io.ReadAll(req.Body)
			if err != nil {
				t.Error(err)
			}
			reports = append(reports, string(raw))
			if len(reports) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected quarantine delivery route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := newDeliveryTestClient(t, enrollment, server, func(_ context.Context, scope Enrollment, payload, signature []byte) error {
		if scope != enrollment || !ed25519.Verify(public, payload, signature) {
			return errors.New("untrusted test offer")
		}
		return nil
	})
	files := testApplyFiles(t)
	applier := reconciledTestApplier(t, files, enrollment)
	sync := func(a *DirectiveApplier) error {
		return a.SyncVerified(t.Context(), client.FetchVerified, client.ReportReceipt)
	}
	if err := sync(applier); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("failed receipt was not surfaced: %v", err)
	}
	if got := readAppliedProjection(t, files); !got.Codex || got.ClaudeCode || got.Cursor || got.Copilot {
		t.Fatalf("first publication lost target scope: %+v", got)
	}
	restarted := reconciledTestApplier(t, files, enrollment)
	if err := sync(restarted); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	current = releaseBody
	mu.Unlock()
	if err := sync(restarted); err != nil {
		t.Fatal(err)
	}
	if got := readAppliedProjection(t, files); got.Codex || got.ClaudeCode || got.Cursor || got.Copilot {
		t.Fatalf("release projection: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 3 || reports[0] != reports[1] {
		t.Fatalf("retry sent different publication receipt: %v", reports)
	}
	for _, expected := range []struct {
		index int
		state Directive
	}{{0, engage}, {2, release}} {
		want, err := json.Marshal(map[string]any{
			"surface_id": expected.state.SurfaceID, "revision": expected.state.Revision, "enabled": expected.state.Engaged,
		})
		if err != nil {
			t.Fatal(err)
		}
		var actual map[string]json.RawMessage
		if err := json.Unmarshal([]byte(reports[expected.index]), &actual); err != nil {
			t.Fatal(err)
		}
		normalized, err := json.Marshal(actual)
		if err != nil || !bytes.Equal(normalized, want) {
			t.Fatalf("invalid publication-only receipt: %s, %v", normalized, err)
		}
	}
}

func TestDeliveryRejectsEntireUntrustedOfferSet(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant-a", CMID: "endpoint1"}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := testVerifiedDirective(enrollment, "codex", 1, true)
	validPayload := deliveryTestPayload(t, enrollment.CMID, target)
	valid := deliveryTestOffer(t, validPayload, ed25519.Sign(private, validPayload))
	otherTenant := testVerifiedDirective(Enrollment{TenantID: "tenant-b", CMID: enrollment.CMID}, "cursor", 1, true)
	otherSurface := testVerifiedDirective(Enrollment{TenantID: enrollment.TenantID, CMID: "endpoint2"}, "cursor", 1, true)
	differentDevice := deliveryTestPayload(t, "endpoint2", target)
	zeroRevision := testVerifiedDirective(enrollment, "codex", 0, true)
	repeatedEnabled := bytes.Replace(validPayload, []byte(`"enabled":true`), []byte(`"enabled":false,"enabled":true`), 1)
	nullEnabled := bytes.Replace(validPayload, []byte(`"enabled":true`), []byte(`"enabled":null`), 1)
	capitalEnabled := bytes.Replace(validPayload, []byte(`"enabled":true`), []byte(`"Enabled":true`), 1)
	batch := func(payload []byte) []byte {
		return deliveryTestOfferSet(t, valid, deliveryTestOffer(t, payload, ed25519.Sign(private, payload)))
	}
	for _, test := range []struct {
		name string
		body []byte
	}{
		{"bad signature after a valid offer", deliveryTestOfferSet(t, valid, deliveryTestOffer(t, validPayload, []byte("bad")))},
		{"other tenant", batch(deliveryTestPayload(t, enrollment.CMID, otherTenant))},
		{"wrong signed device", batch(differentDevice)},
		{"wrong surface CMID", batch(deliveryTestPayload(t, enrollment.CMID, otherSurface))},
		{"zero revision", batch(deliveryTestPayload(t, enrollment.CMID, zeroRevision))},
		{"duplicate enabled", batch(repeatedEnabled)},
		{"null enabled", batch(nullEnabled)},
		{"different case", batch(capitalEnabled)},
		{"non-array offers", []byte(`{"offers":null}`)},
		{"duplicate offer set member", []byte(`{"offers":[],"offers":[]}`)},
		{"too many offers", deliveryTestOfferSet(t, valid, valid, valid, valid, valid)},
		{"oversized body", bytes.Repeat([]byte{' '}, maxDirectiveDeliveryBody+1)},
		{"same product twice", deliveryTestOfferSet(t, valid, valid)},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport := deliveryTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					t.Error("rejected offer set caused a receipt request")
				}
				return deliveryTestResponse(http.StatusOK, test.body), nil
			})
			config := deliveryTestConfig(enrollment)
			config.Transport = transport
			config.VerifyOffer = func(_ context.Context, _ Enrollment, payload, signature []byte) error {
				if !ed25519.Verify(public, payload, signature) {
					return errors.New("untrusted test offer")
				}
				return nil
			}
			client, err := NewDeliveryClient(config)
			if err != nil {
				t.Fatal(err)
			}
			files := testApplyFiles(t)
			applier := reconciledTestApplier(t, files, enrollment)
			if err := applier.SyncVerified(t.Context(), client.FetchVerified, client.ReportReceipt); err == nil {
				t.Fatal("sync accepted invalid offer set")
			}
			if got := readAppliedProjection(t, files); got.Codex || got.ClaudeCode || got.Cursor || got.Copilot {
				t.Fatalf("invalid set was partially applied: %+v", got)
			}
		})
	}
}

func TestDeliveryClientBindsRoutesAndCredentials(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant-a", CMID: "endpoint1"}
	for _, input := range []struct{ offer, receipt string }{
		{"http://approved.example/a", "https://approved.example/b"},
		{"https://approved.example/a", "https://different.example/b"},
		{"https://approved.example/a", "https://approved.example/a"},
		{"https://user@approved.example/a", "https://approved.example/b"},
		{"https://approved.example/a?untrusted=1", "https://approved.example/b"},
	} {
		config := deliveryTestConfig(enrollment)
		config.OfferURL, config.ReceiptURL = input.offer, input.receipt
		if _, err := NewDeliveryClient(config); err == nil {
			t.Fatalf("unsafe routes accepted: %+v", input)
		}
	}
	for _, missing := range []string{"bearer", "verifier", "enrollment"} {
		config := deliveryTestConfig(enrollment)
		switch missing {
		case "bearer":
			config.CMIDBearer = nil
		case "verifier":
			config.VerifyOffer = nil
		case "enrollment":
			config.Enrollment = Enrollment{}
		}
		if _, err := NewDeliveryClient(config); err == nil {
			t.Fatalf("client started without %s", missing)
		}
	}

	var credentials, requests int
	config := deliveryTestConfig(enrollment)
	config.CMIDBearer = func(context.Context, Enrollment) (string, error) {
		credentials++
		return testCMIDBearer, nil
	}
	config.Transport = deliveryTestTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		resp := deliveryTestResponse(http.StatusTemporaryRedirect, []byte("untrusted-response-body"))
		resp.Header.Set("Location", "https://different.example/redirect")
		return resp, nil
	})
	client, err := NewDeliveryClient(config)
	if err != nil {
		t.Fatal(err)
	}
	foreign := Enrollment{TenantID: enrollment.TenantID, CMID: "endpoint2"}
	if _, err := client.FetchVerified(t.Context(), foreign); err == nil {
		t.Fatal("poll accepted a different enrollment")
	}
	if err := client.ReportReceipt(t.Context(), enrollment, DirectiveReceipt{
		SurfaceID: testVerifiedDirective(foreign, "codex", 1, true).SurfaceID, Revision: 1, Engaged: true,
	}); err == nil {
		t.Fatal("receipt accepted a different device")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.FetchVerified(ctx, enrollment); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled poll = %v", err)
	}
	if credentials != 0 || requests != 0 {
		t.Fatalf("ineligible calls requested credentials or network: %d, %d", credentials, requests)
	}
	if _, err := client.FetchVerified(t.Context(), enrollment); err == nil ||
		!strings.Contains(err.Error(), "HTTP 307") || strings.Contains(err.Error(), "untrusted-response-body") {
		t.Fatalf("unexpected redirection result: %v", err)
	}
	if credentials != 1 || requests != 1 {
		t.Fatalf("redirect obtained or resent a credential: %d creds, %d requests", credentials, requests)
	}
}

func TestDeliveryClientAcceptsAnExplicitEmptyOfferSet(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant-a", CMID: "endpoint1"}
	config := deliveryTestConfig(enrollment)
	config.Transport = deliveryTestTransport(func(*http.Request) (*http.Response, error) {
		return deliveryTestResponse(http.StatusOK, []byte(`{"offers":[]}`)), nil
	})
	client, err := NewDeliveryClient(config)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.FetchVerified(t.Context(), enrollment)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty offer set returned %v, %v", got, err)
	}
}

type deliveryTestTransport func(*http.Request) (*http.Response, error)

func (f deliveryTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func deliveryTestResponse(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func deliveryTestConfig(enrollment Enrollment) DeliveryConfig {
	return DeliveryConfig{
		Enrollment: enrollment,
		OfferURL:   "https://gateway.example" + testDeliveryOfferPath,
		ReceiptURL: "https://gateway.example" + testDeliveryReceiptPath,
		CMIDBearer: func(context.Context, Enrollment) (string, error) { return testCMIDBearer, nil },
		VerifyOffer: func(context.Context, Enrollment, []byte, []byte) error {
			return errors.New("unexpected signature verification")
		},
	}
}

func newDeliveryTestClient(t *testing.T, enrollment Enrollment, server *httptest.Server, verifier func(context.Context, Enrollment, []byte, []byte) error) *DeliveryClient {
	t.Helper()
	config := deliveryTestConfig(enrollment)
	config.OfferURL, config.ReceiptURL = server.URL+testDeliveryOfferPath, server.URL+testDeliveryReceiptPath
	config.Transport, config.VerifyOffer = server.Client().Transport, verifier
	client, err := NewDeliveryClient(config)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func deliveryTestPayload(t *testing.T, cmid string, directive Directive) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"tenant_id": directive.TenantID, "cmid": cmid, "surface_id": directive.SurfaceID,
		"revision": directive.Revision, "enabled": directive.Engaged,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func deliveryTestOffer(t *testing.T, payload, signature []byte) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(map[string][]byte{"payload": payload, "signature": signature})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func deliveryTestOfferSet(t *testing.T, offers ...json.RawMessage) []byte {
	t.Helper()
	data, err := json.Marshal(map[string][]json.RawMessage{"offers": offers})
	if err != nil {
		t.Fatal(err)
	}
	return data
}
