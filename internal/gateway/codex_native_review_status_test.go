// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestCodexNativeReviewStatusIsAuthenticatedLocalRead(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.Gateway.Token = "gateway-test-token"
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	api.codexNativeReviewStatus = func() codexNativeReviewStatus {
		return codexNativeReviewStatus{"registered", "Relaunch Codex Desktop to use the registered hook."}
	}
	read := api.tokenAuth(http.HandlerFunc(api.handleCodexNativeReviewStatus))
	for _, tc := range []struct {
		name, method, peer, token string
		code                      int
	}{
		{"local read", http.MethodGet, "127.0.0.1:1234", cfg.Gateway.Token, http.StatusOK},
		{"anonymous", http.MethodGet, "127.0.0.1:1234", "", http.StatusUnauthorized},
		{"remote", http.MethodGet, "192.0.2.1:1234", cfg.Gateway.Token, http.StatusNotFound},
		{"write", http.MethodPost, "127.0.0.1:1234", cfg.Gateway.Token, http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, codexNativeReviewStatusPath, nil)
			r.RemoteAddr = tc.peer
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			read.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("status=%d, want %d: %s", w.Code, tc.code, w.Body)
			}
			if tc.code == http.StatusOK {
				var status codexNativeReviewStatus
				if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.State != "registered" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("status=%+v headers=%v error=%v", status, w.Header(), err)
				}
			}
		})
	}
}

func TestCodexNativeReviewFileIdentitiesRejectReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "launcher")
	if err := os.WriteFile(path, []byte("old"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := codexNativeReviewFileIdentities([]string{path})
	if err != nil || !codexNativeReviewFilesMatch(files) {
		t.Fatalf("unchanged launcher was not verified: %v", err)
	}
	next := path + ".new"
	if err := os.WriteFile(next, []byte("new"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if codexNativeReviewFilesMatch(files) {
		t.Fatal("replacement launcher still matched the captured identity")
	}
}
