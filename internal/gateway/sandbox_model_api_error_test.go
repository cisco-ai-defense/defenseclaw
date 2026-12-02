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

//go:build !windows

package gateway

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

func otlpLogsWith(attrs ...string) string {
	return `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},` +
		`"scopeLogs":[{"logRecords":[{"body":{"stringValue":"claude_code.api_error"},"attributes":[` + strings.Join(attrs, ",") + `]}]}]}]}`
}

func otlpAttr(key, value string) string {
	return `{"key":"` + key + `","value":{"stringValue":"` + value + `"}}`
}

// sandbox-visibility GAP-0378: Claude Code's api_error record with HTTP
// 401, as stringValue or intValue, plain or gzip; nothing else.
func TestRejectedModelKeyStatusReadsClaudeCodeAPIErrors(t *testing.T) {
	gz := func(s string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(s))
		_ = zw.Close()
		return buf.Bytes()
	}
	rejected := otlpLogsWith(otlpAttr("event.name", "api_error"), otlpAttr("status_code", "401"), otlpAttr("error", "invalid key"))
	for _, tc := range []struct {
		name     string
		body     []byte
		encoding string
		want     int
	}{
		{"401 string", []byte(rejected), "", 401},
		{"401 int", []byte(otlpLogsWith(otlpAttr("event.name", "api_error"), `{"key":"status_code","value":{"intValue":"401"}}`)), "", 401},
		{"401 int number", []byte(otlpLogsWith(otlpAttr("event.name", "api_error"), `{"key":"status_code","value":{"intValue":401}}`)), "", 401},
		{"401 gzip", gz(rejected), "gzip", 401},
		{"403", []byte(otlpLogsWith(otlpAttr("event.name", "api_error"), otlpAttr("status_code", "403"))), "", 0},
		{"429", []byte(otlpLogsWith(otlpAttr("event.name", "api_error"), otlpAttr("status_code", "429"))), "", 0},
		{"api_request 401", []byte(otlpLogsWith(otlpAttr("event.name", "api_request"), otlpAttr("status_code", "401"))), "", 0},
		{"not json", []byte("not json"), "", 0},
		{"other encoding", []byte(rejected), "br", 0},
	} {
		if got := rejectedModelKeyStatus(tc.body, tc.encoding); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The ingress tells the manager of a claudecode binding's rejected key and
// passes the logs body on unchanged; another connector's logs, and a body
// without a rejection, tell it nothing.
func TestSandboxIngressNamesARejectedKeyFromTheHarnessTelemetry(t *testing.T) {
	var mu sync.Mutex
	var told []SandboxHookDecision
	f := newSandboxIngressFixture(t, func(c *SandboxIngressConfig) {
		c.OnModelAPIError = func(d SandboxHookDecision) {
			mu.Lock()
			defer mu.Unlock()
			told = append(told, d)
		}
	})
	rejected := otlpLogsWith(otlpAttr("event.name", "api_error"), otlpAttr("status_code", "401"))
	// Through the whole ingress, with the claudecode binding's token.
	f.do(t, http.MethodPost, "/v1/logs", f.claudeTok, rejected)
	mu.Lock()
	if len(told) != 1 || told[0].BindingID != f.claude.ID || told[0].ModelStatus != 401 {
		mu.Unlock()
		t.Fatalf("the ingress told %+v, want one 401 for %s", told, f.claude.SandboxName)
	}
	told = nil
	mu.Unlock()
	var seen []byte
	f.handler = sandboxModelAPIErrorTap(f.api.sandboxIngressState(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = nil
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		seen = buf.Bytes()
		w.WriteHeader(http.StatusOK)
	}))
	post := func(path string, binding string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(rejected))
		req.Header.Set("Content-Type", "application/json")
		b := f.claude
		if binding == "codex" {
			b = f.codex
		}
		req = req.WithContext(withSandboxIngressRoute(sandboxauth.WithRequest(req.Context(), b, nil), sandboxauth.RouteOTLP))
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := post("/v1/logs", "claude"); rec.Code != http.StatusOK || string(seen) != rejected {
		t.Fatalf("logs post: %d, passed on %q", rec.Code, seen)
	}
	post("/v1/metrics", "claude")
	post("/v1/logs", "codex")
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 1 || told[0].SandboxName != f.claude.SandboxName || told[0].BindingID != f.claude.ID ||
		told[0].ModelStatus != 401 || told[0].Event != "api_error" {
		t.Fatalf("told = %+v, want one 401 for %s", told, f.claude.SandboxName)
	}
}
