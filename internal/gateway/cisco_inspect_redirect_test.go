// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestCiscoInspectClientsDoNotFollowRedirects(t *testing.T) {
	clients := map[string]func(endpoint string) Inspector{
		"cmid": func(endpoint string) Inspector {
			return NewCiscoDefenseClawInspectClient(&config.CiscoAIDefenseConfig{Endpoint: endpoint, TimeoutMs: 3000}, newFakeCloudProvider("tok"))
		},
		"api key": func(endpoint string) Inspector {
			return NewCiscoInspectClient(&config.CiscoAIDefenseConfig{Endpoint: endpoint, APIKey: "test-key", TimeoutMs: 3000}, "")
		},
	}
	for name, newClient := range clients {
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(name+"/"+http.StatusText(status), func(t *testing.T) {
				var targetCalls atomic.Int32
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					targetCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"is_safe":true,"action":"Allow"}`))
				}))
				t.Cleanup(target.Close)
				var endpointCalls atomic.Int32
				endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					endpointCalls.Add(1)
					http.Redirect(w, r, target.URL+r.URL.Path, status)
				}))
				t.Cleanup(endpoint.Close)

				verdict := newClient(endpoint.URL).Inspect(context.Background(), []ChatMessage{{Role: "user", Content: "hello"}})

				if verdict != nil {
					t.Fatalf("verdict = %+v, want none from a redirect", verdict)
				}
				if got := targetCalls.Load(); got != 0 {
					t.Fatalf("redirect target called %d times, want 0", got)
				}
				if got := endpointCalls.Load(); got != 1 {
					t.Fatalf("endpoint called %d times, want 1", got)
				}
			})
		}
	}
}
