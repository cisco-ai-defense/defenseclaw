//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package secretclient

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func fixtureCredential(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	idDir := filepath.Join(root, "bx-0123456789ab")
	privateDir := filepath.Join(idDir, "private")
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(privateDir, "helper.cred")
	token := helperTokenPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x37}, 32))
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func fixtureArgs(file, port string) []string {
	return []string{"--credential-file", file, "--id", "bx-0123456789ab", "--port", port, "--name", "ANTHROPIC_API_KEY"}
}

func TestBoxSecretClientReadsOneScopedValueFromLocalAPI(t *testing.T) {
	file := fixtureCredential(t)
	wantToken, err := helperToken(file)
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != http.MethodGet || r.URL.Path != sandboxapi.PathSecret ||
			r.URL.Query().Get("id") != "bx-0123456789ab" || r.URL.Query().Get("name") != "ANTHROPIC_API_KEY" ||
			r.Header.Get("Authorization") != "Bearer "+wantToken {
			t.Errorf("secret request was not scoped to its Box and name")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "fixture-secret")
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if got := Run(fixtureArgs(file, u.Port()), &out, &errs); got != 0 || out.String() != "fixture-secret" || errs.Len() != 0 || hits != 1 {
		t.Fatalf("result=%d output matches=%t stderr empty=%t hits=%d", got, out.String() == "fixture-secret", errs.Len() == 0, hits)
	}
}

func TestBoxSecretClientRejectsInvalidArgsBeforeAnyRead(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "bx-0123456789ab", "private", "helper.cred")
	for _, args := range [][]string{
		{"--unknown"},
		fixtureArgs(missing, "1"),
		fixtureArgs("relative/helper.cred", "1234"),
		fixtureArgs("/private/bx-0123456789ab/private/helper.cred", "0"),
	} {
		var out, errs bytes.Buffer
		code := Run(args, &out, &errs)
		if args[0] == "--unknown" || args[1] == "relative/helper.cred" || args[5] == "0" {
			if code != 2 || out.Len() != 0 {
				t.Fatalf("invalid args: result=%d output bytes=%d", code, out.Len())
			}
		} else if code != 1 || out.Len() != 0 {
			t.Fatalf("absent credential: result=%d output bytes=%d", code, out.Len())
		}
	}
	var out, errs bytes.Buffer
	if code := Run([]string{"--help"}, &out, &errs); code != 0 || !strings.HasPrefix(out.String(), "usage:") || errs.Len() != 0 {
		t.Fatalf("help: result=%d output=%q stderr=%q", code, out.String(), errs.String())
	}
	if !IsInvocation([]string{"sandbox", "secret", "--help"}) || IsInvocation([]string{"sandbox", "status"}) {
		t.Fatal("internal command dispatch changed")
	}
}

func TestBoxSecretClientDoesNotPrintRefusalOrOversizeBody(t *testing.T) {
	file := fixtureCredential(t)
	var redirectedHits atomic.Int32
	var redirectedBearer atomic.Bool
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			redirectedBearer.Store(true)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "fixture-secret")
	}))
	defer redirectTarget.Close()
	for _, tc := range []struct {
		name, body, cache, contentType string
		status, wantCode               int
	}{
		{"refused", "private-detail", "no-store", "text/plain", http.StatusNotFound, 1},
		{"redirect", "private-detail", "no-store", "text/plain", http.StatusFound, 1},
		{"oversize", strings.Repeat("s", 16<<10+1), "no-store", "text/plain", http.StatusOK, 1},
		{"cacheable success", "private-detail", "public, max-age=60", "text/plain", http.StatusOK, 1},
		{"wrong content type", "private-detail", "no-store", "application/json", http.StatusOK, 1},
		{"valid twin", "fixture-secret", "no-store", "text/plain", http.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Cache-Control", tc.cache)
				w.Header().Set("Content-Type", tc.contentType)
				if tc.status == http.StatusFound {
					w.Header().Set("Location", redirectTarget.URL+"/landing")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			var out, errs bytes.Buffer
			code := Run(fixtureArgs(file, u.Port()), &out, &errs)
			if code != tc.wantCode || (tc.wantCode == 0 && (out.String() != "fixture-secret" || errs.Len() != 0)) ||
				(tc.wantCode != 0 && (out.Len() != 0 || strings.Contains(errs.String(), "private-detail") ||
					strings.Contains(errs.String(), "fixture"))) || redirectedHits.Load() != 0 || redirectedBearer.Load() {
				t.Fatalf("response guard: result=%d output bytes=%d redirect_hits=%d bearer_sent=%t",
					code, out.Len(), redirectedHits.Load(), redirectedBearer.Load())
			}
		})
	}
}

func TestBoxSecretClientRejectsLinkedOrPublicCredential(t *testing.T) {
	file := fixtureCredential(t)
	linked := filepath.Join(filepath.Dir(file), "old.cred")
	if err := os.Rename(file, linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linked, file); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := helperToken(file); err == nil {
		t.Fatal("linked helper credential accepted")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(linked, file); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := helperToken(file); err == nil {
		t.Fatal("public helper credential accepted")
	}
}
