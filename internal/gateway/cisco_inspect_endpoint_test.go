// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestCiscoInspectEndpointForms(t *testing.T) {
	for _, tc := range []struct {
		name, route string
		newClient   func(*config.CiscoAIDefenseConfig) Inspector
	}{
		{"api key", "/api/v1/inspect/chat", func(cfg *config.CiscoAIDefenseConfig) Inspector {
			return NewCiscoInspectClient(cfg, "")
		}},
		{"managed", "/api/v1/inspect/defense_claw", func(cfg *config.CiscoAIDefenseConfig) Inspector {
			return NewCiscoDefenseClawInspectClient(cfg, newFakeCloudProvider("provided by test fixture"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.route {
					t.Errorf("inspection request path = %s; want %s", r.URL.Path, tc.route)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"is_safe":true,"action":"Allow"}`)
			}))
			t.Cleanup(server.Close)

			for _, suffix := range []string{"", "/api/v1", "/api/v1/"} {
				t.Run("endpoint"+suffix, func(t *testing.T) {
					cfg := config.CiscoAIDefenseConfig{Endpoint: server.URL + suffix, APIKey: "provided by test fixture"}
					client := tc.newClient(&cfg)
					if verdict := client.Inspect(t.Context(), []ChatMessage{{Role: "user", Content: "Hello"}}); verdict == nil {
						t.Fatal("expected inspection verdict for a healthy API")
					}
				})
			}
		})
	}
}
