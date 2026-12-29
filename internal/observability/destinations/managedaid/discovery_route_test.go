// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managedaid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
)

const (
	v1Path = config.ObservabilityV8ManagedAIDIngestPath
	v2Path = config.ObservabilityV8ManagedAIDDiscoveryIngestPath
)

// routeServer answers the v2 discovery route with v2Status and v2Body and
// the v1 route with 202, and records the path of every POST.
type routeServer struct {
	mu    sync.Mutex
	paths []string
}

func (server *routeServer) start(t *testing.T, v2Status int, v2Body string) *httptest.Server {
	t.Helper()
	httpServer := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		server.mu.Lock()
		server.paths = append(server.paths, request.URL.Path)
		server.mu.Unlock()
		if request.URL.Path == v2Path {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(v2Status)
			_, _ = writer.Write([]byte(v2Body))
			return
		}
		writer.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(httpServer.Close)
	return httpServer
}

func (server *routeServer) snapshot() []string {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]string(nil), server.paths...)
}

func discoveryTestAdapter(t *testing.T, httpServer *httptest.Server, discoveryV2 bool) *Adapter {
	t.Helper()
	source := testConfig(httpServer.URL + v1Path)
	source.Network.AllowPrivateNetworks = true
	source.DiscoveryV2 = discoveryV2
	adapter, err := New(t.Context(), source, &testResolver{provider: &testProvider{token: "managed-token"}})
	if err != nil {
		t.Fatal(err)
	}
	adapter.client = httpServer.Client()
	t.Cleanup(adapter.CloseIdleConnections)
	return adapter
}

func discoveryTestPayload(t *testing.T, recordID string) delivery.Payload {
	t.Helper()
	return managedGoldenPayload(t, recordID, "ai.discovery", "ai.discovery.completed",
		string(config.ObservabilityV8ManagedMCPInventoryAction), map[string]any{
			"defenseclaw.ai.discovery.source":         "endpoint_mcp_inventory",
			"defenseclaw.ai.discovery.result":         "completed",
			"defenseclaw.ai.discovery.signals_total":  1,
			"defenseclaw.ai.discovery.active_signals": 1,
			"defenseclaw.ai.discovery.errors":         0,
			"defenseclaw.inventory.mcp.identifiers": []any{
				map[string]any{"name": "safe-server", "url_host": "mcp.example.test:8443"},
			},
			"defenseclaw.inventory.mcp.metadata": []any{
				map[string]any{"transport": "stdio", "command_basename": "mcp-server", "auth_provider_type": "oauth", "disabled": false},
			},
		})
}

// deliverEach enqueues and flushes each payload in turn, so every payload is
// its own batch whatever its lane.
func deliverEach(t *testing.T, adapter *Adapter, payloads ...delivery.Payload) {
	t.Helper()
	dispatcher := testDispatcher(t, adapter)
	for _, payload := range payloads {
		if result := dispatcher.Enqueue(payload); !result.Accepted() {
			t.Fatalf("enqueue = %+v", result)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := dispatcher.Flush(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	flushAndClose(t, dispatcher)
}

func TestDiscoveryV2SendsOnlyDiscoveryBatchesToV2(t *testing.T) {
	server := &routeServer{}
	adapter := discoveryTestAdapter(t, server.start(t, http.StatusAccepted, ""), true)
	deliverEach(t, adapter, discoveryTestPayload(t, "discovery-1"), testPayload(t))
	if got, want := server.snapshot(), []string{v2Path, v1Path}; !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
	if route, ok := CurrentDiscoveryIngestRoute(); !ok || route != (DiscoveryIngestRoute{Path: v2Path}) {
		t.Fatalf("route = %+v, %t", route, ok)
	}
}

func TestDiscoveryOnV1WithoutAIDefense2(t *testing.T) {
	server := &routeServer{}
	adapter := discoveryTestAdapter(t, server.start(t, http.StatusAccepted, ""), false)
	deliverEach(t, adapter, discoveryTestPayload(t, "discovery-1"))
	if got, want := server.snapshot(), []string{v1Path}; !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
	if lane := adapter.BatchLane(delivery.RoutingIdentity{Bucket: "ai.discovery"}); lane != "" {
		t.Fatalf("1.0 adapter lane = %q", lane)
	}
	if route, ok := CurrentDiscoveryIngestRoute(); !ok || route != (DiscoveryIngestRoute{Path: v1Path}) {
		t.Fatalf("route = %+v, %t", route, ok)
	}
}

func TestDiscoveryV2RefusalFallsBackToV1AndStays(t *testing.T) {
	for name, refusal := range map[string]struct {
		status int
		body   string
	}{
		"route not served": {http.StatusNotFound, `{"code":5,"message":"Not Found"}`},
		"tenant not 2.0":   {http.StatusForbidden, `{"code":7,"message":"not_aid2","details":[]}`},
	} {
		t.Run(name, func(t *testing.T) {
			server := &routeServer{}
			adapter := discoveryTestAdapter(t, server.start(t, refusal.status, refusal.body), true)
			deliverEach(t, adapter, discoveryTestPayload(t, "discovery-1"), discoveryTestPayload(t, "discovery-2"))
			if got, want := server.snapshot(), []string{v2Path, v1Path, v1Path}; !reflect.DeepEqual(got, want) {
				t.Fatalf("paths = %v, want %v", got, want)
			}
			if route, ok := CurrentDiscoveryIngestRoute(); !ok || route != (DiscoveryIngestRoute{Path: v1Path, Fallback: true}) {
				t.Fatalf("route = %+v, %t", route, ok)
			}
		})
	}
}

func TestDiscoveryFallbackClearsOnAcceptedConfig(t *testing.T) {
	server := &routeServer{}
	adapter := discoveryTestAdapter(t, server.start(t, http.StatusNotFound, ""), true)
	deliverEach(t, adapter, discoveryTestPayload(t, "discovery-1"))
	if !adapter.discoveryFallback.Load() {
		t.Fatal("refusal did not set the fallback")
	}
	ClearDiscoveryFallback()
	if route, ok := CurrentDiscoveryIngestRoute(); !ok || route != (DiscoveryIngestRoute{Path: v2Path}) {
		t.Fatalf("route after accepted config = %+v, %t", route, ok)
	}
}

func TestDiscoveryV2AuthenticationRefusalDoesNotFallBack(t *testing.T) {
	server := &routeServer{}
	adapter := discoveryTestAdapter(t, server.start(t, http.StatusForbidden, `{"code":7,"message":"forbidden"}`), true)
	dispatcher := testDispatcher(t, adapter)
	if result := dispatcher.Enqueue(discoveryTestPayload(t, "discovery-1")); !result.Accepted() {
		t.Fatalf("enqueue = %+v", result)
	}
	flushAndClose(t, dispatcher)
	if got, want := server.snapshot(), []string{v2Path}; !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
	if adapter.discoveryFallback.Load() {
		t.Fatal("an authentication 403 switched discovery to v1")
	}
}

func TestDiscoveryIngestEndpointKeepsOrigin(t *testing.T) {
	got, ok := discoveryIngestEndpoint("https://us.api.inspect.aidefense.security.cisco.com:8443" + v1Path)
	if !ok || got != "https://us.api.inspect.aidefense.security.cisco.com:8443"+v2Path {
		t.Fatalf("discovery endpoint = %q, %t", got, ok)
	}
}

func TestDiscoveryRouteRefused(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{http.StatusNotFound, "", true},
		{http.StatusForbidden, `{"code":7,"message":"not_aid2"}`, true},
		{http.StatusForbidden, `{"code":7,"message":"forbidden"}`, false},
		{http.StatusForbidden, `not json`, false},
		{http.StatusForbidden, strings.Repeat(" ", 8) + `{"message":"not_aid2 "}`, false},
		{http.StatusUnauthorized, `{"message":"not_aid2"}`, false},
		{http.StatusAccepted, "", false},
	} {
		if got := discoveryRouteRefused(tc.status, []byte(tc.body)); got != tc.want {
			t.Fatalf("discoveryRouteRefused(%d, %q) = %t, want %t", tc.status, tc.body, got, tc.want)
		}
	}
}
