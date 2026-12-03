// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// GAP-2421: profile-explain --connector with a 20000-character argument
// printed a bare "answered 400 Bad Request": the refusal quoted the whole
// name, so the answer was too long for the CLI to read its reason. The name
// is bounded, so the reason and the valid connectors reach the CLI.
func TestGAP2421UnknownConnectorRefusalStaysReadable(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{"strict": {Mode: "action"}}
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	api.setGuardrailProfiles(&guardrailProfileSet{base: cfg, profiles: map[string]config.DerivedGuardrailProfile{}, defaultProfile: "strict"})
	t.Cleanup(func() { api.setGuardrailProfiles(nil) })
	long := strings.Repeat("x", 20000)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/guardrail/profiles/resolve?connector="+url.QueryEscape(long), nil)
	req.RemoteAddr = "127.0.0.1:40000"
	response := httptest.NewRecorder()
	api.handleGuardrailProfileResolve(response, req)
	body := response.Body.String()
	if response.Code != http.StatusBadRequest || !strings.Contains(body, "unknown connector") || !strings.Contains(body, "valid connectors: amp") {
		t.Fatalf("long connector = %d %s", response.Code, body[:min(len(body), 300)])
	}
	if len(body) > 4096 {
		t.Fatalf("the refusal is %d bytes; the CLI reads 4096", len(body))
	}
}
