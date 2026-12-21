// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managedaid

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/push"
)

const (
	skillScanTestUpload   = "533a5e74-6e06-4302-962b-173c37f8dc8e"
	skillScanTestResource = "8b608db7-6752-4e6d-a08c-b851d50ab377"
	skillScanTestScan     = "d87e683d-faad-4249-afd0-e8d7227ef2ba"
	skillScanTestToken    = "synthetic-device-token"
)

func TestNativeSkillScanExactZIPRoundTrip(t *testing.T) {
	archive := testSkillScanZIP(t)
	digest := sha256.Sum256(archive)
	ref := SkillScanDiscovery{
		ComponentKey: "endpoint-skill-entry-" + strings.Repeat("a", 64),
		ContentHash:  "sha256:" + strings.Repeat("b", 64),
	}
	var uploaded, started atomic.Bool
	const objectPath = "/synthetic/skill.zip"
	const signature = "signature=fixture%2Bvalue&size=fixture"
	storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != objectPath || r.URL.RawQuery != signature ||
			r.ContentLength != int64(len(archive)) || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cookie") != "" {
			t.Error("invalid storage PUT method, signature, length, or authentication")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(len(archive))+1))
		if err != nil || !bytes.Equal(data, archive) {
			t.Error("storage received different ZIP bytes")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		uploaded.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(storage.Close)

	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+skillScanTestToken {
			t.Error("missing Gateway CMID token")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/defenseclaw/skills/uploads":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" {
				t.Error("invalid registration request")
			}
			var meta struct {
				FileName       string             `json:"file_name"`
				Size           int                `json:"size"`
				ArtifactSHA256 string             `json:"artifact_sha256"`
				Discovery      SkillScanDiscovery `json:"discovery"`
			}
			decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&meta); err != nil || meta.FileName != "demo-skill.zip" ||
				meta.Size != len(archive) || meta.ArtifactSHA256 != hex.EncodeToString(digest[:]) || meta.Discovery != ref {
				t.Error("registration did not bind the exact ZIP")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			writeSkillScanTestJSON(t, w, map[string]string{
				"upload_id": skillScanTestUpload, "upload_url": storage.URL + objectPath + "?" + signature,
			})
		case "/api/v1/defenseclaw/skills/uploads/" + skillScanTestUpload + "/scan":
			if r.Method != http.MethodPost || r.ContentLength != 0 || r.URL.RawQuery != "" || !uploaded.Load() {
				t.Error("start request preceded PUT or has unexpected input")
				w.WriteHeader(http.StatusConflict)
				return
			}
			started.Store(true)
			writeSkillScanTestJSON(t, w, map[string]string{
				"resource_id": skillScanTestResource, "scan_id": skillScanTestScan, "status": "IN_PROGRESS",
			})
		case "/api/v1/defenseclaw/skills/" + skillScanTestResource:
			if r.Method != http.MethodGet || r.ContentLength != 0 ||
				r.URL.RawQuery != "scan_id="+skillScanTestScan || !started.Load() {
				t.Error("status request did not pin the started run")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			writeSkillScanTestJSON(t, w, map[string]any{
				"resource_id": skillScanTestResource,
				"last_scan":   map[string]string{"scan_id": skillScanTestScan, "status": "COMPLETED"},
			})
		default:
			t.Error("unexpected Gateway route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(gateway.Close)
	client, resolver := newNativeSkillScanTestClient(t, gateway, storage)
	if resolver.calls.Load() != 0 {
		t.Fatal("constructor resolved CMID")
	}
	uploadID, err := client.RegisterAndUpload(t.Context(), "demo-skill.zip", archive, &ref)
	if err != nil || uploadID != skillScanTestUpload {
		t.Fatalf("register and upload failed: %v", err)
	}
	run, err := client.Start(t.Context(), uploadID)
	if err != nil || run != (SkillScanRun{skillScanTestResource, skillScanTestScan, "IN_PROGRESS"}) {
		t.Fatalf("start returned %+v, %v", run, err)
	}
	done, err := client.Status(t.Context(), run.ResourceID, run.ScanID)
	if err != nil || done != (SkillScanRun{skillScanTestResource, skillScanTestScan, "COMPLETED"}) {
		t.Fatalf("status returned %+v, %v", done, err)
	}
	if resolver.calls.Load() != 3 {
		t.Fatal("storage or constructor resolved CMID")
	}
}

func TestNativeSkillScanRejectsForeignOriginsAndRedirects(t *testing.T) {
	archive := testSkillScanZIP(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("request followed an unapproved origin")
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(target.Close)
	storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capture", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(storage.Close)

	tests := []struct {
		name string
		url  string
		want error
	}{
		{name: "unapproved upload origin", url: target.URL + "/foreign?secret=fixture", want: ErrSkillScanInvalid},
		{name: "storage redirect", url: storage.URL + "/redirect?secret=fixture", want: ErrSkillScanUpload},
		{name: "gateway redirect", want: ErrSkillScanUnavailable},
	}
	for _, trial := range tests {
		t.Run(trial.name, func(t *testing.T) {
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if trial.url == "" {
					http.Redirect(w, r, target.URL+"/capture", http.StatusTemporaryRedirect)
					return
				}
				writeSkillScanTestJSON(t, w, map[string]string{
					"upload_id": skillScanTestUpload, "upload_url": trial.url,
				})
			}))
			t.Cleanup(gateway.Close)
			client, _ := newNativeSkillScanTestClient(t, gateway, storage)
			// Trust all fixture certificates so the request would reach the
			// redirect target if scope or redirect checks were bypassed.
			trustSkillScanTestServer(client.gatewayClient, target)
			trustSkillScanTestServer(client.storageClient, target)
			uploadID, err := client.RegisterAndUpload(t.Context(), "demo-skill.zip", archive, nil)
			if uploadID != "" || !errors.Is(err, trial.want) {
				t.Fatalf("unexpected upload result: %v", err)
			}
			for _, hidden := range []string{"secret", target.URL, skillScanTestToken} {
				if strings.Contains(err.Error(), hidden) {
					t.Error("upload error exposed request details")
				}
			}
		})
	}
}

func TestNativeSkillScanBoundedPinnedStatusAndAuthentication(t *testing.T) {
	storage := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(storage.Close)
	exact := `{"resource_id":"` + skillScanTestResource + `","last_scan":{"scan_id":"` + skillScanTestScan + `","status":"COMPLETED"}}`
	tests := []struct {
		name   string
		body   string
		status int
		want   error
	}{
		{name: "wrong run", body: strings.Replace(exact, skillScanTestScan, skillScanTestUpload, 1), want: ErrSkillScanInvalid},
		{name: "invalid status", body: strings.Replace(exact, "COMPLETED", "SUCCESS", 1), want: ErrSkillScanInvalid},
		{name: "duplicate key", body: strings.Replace(exact, `"status":"COMPLETED"`, `"status":"PENDING","status":"COMPLETED"`, 1), want: ErrSkillScanInvalid},
		{name: "oversize", body: exact + strings.Repeat(" ", maxSkillScanResponse), want: ErrSkillScanInvalid},
		{name: "authentication expired", body: "synthetic-private-error", status: http.StatusUnauthorized, want: ErrSkillScanAuth},
	}
	for _, trial := range tests {
		t.Run(trial.name, func(t *testing.T) {
			var requests atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if trial.status != 0 {
					w.WriteHeader(trial.status)
				}
				_, _ = io.WriteString(w, trial.body)
			}))
			t.Cleanup(gateway.Close)
			client, resolver := newNativeSkillScanTestClient(t, gateway, storage)
			if _, err := client.Status(t.Context(), skillScanTestResource, "wrong/resource"); !errors.Is(err, ErrSkillScanInvalid) || requests.Load() != 0 {
				t.Fatal("malformed scan ID reached Gateway")
			}
			_, err := client.Status(t.Context(), skillScanTestResource, skillScanTestScan)
			if !errors.Is(err, trial.want) || strings.Contains(err.Error(), "synthetic-private-error") || requests.Load() != 1 {
				t.Fatalf("unexpected exact status result: %v", err)
			}
			_, invalidates := resolver.provider.(*testProvider).snapshot()
			if (trial.status == http.StatusUnauthorized && invalidates != 1) ||
				(trial.status != http.StatusUnauthorized && invalidates != 0) {
				t.Fatal("unexpected provider invalidation")
			}
		})
	}
}

func testSkillScanZIP(t *testing.T) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	manifest, err := writer.Create("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(manifest, "# Demo skill\n\nSynthetic text-only fixture.\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func newNativeSkillScanTestClient(t *testing.T, gateway, storage *httptest.Server) (*SkillScanClient, *testResolver) {
	t.Helper()
	resolver := &testResolver{provider: &testProvider{token: skillScanTestToken}}
	client, err := NewSkillScanClient(t.Context(), gateway.URL+config.ObservabilityV8ManagedAIDIngestPath,
		storage.URL, resolver, push.NetworkOptions{AllowPrivateNetworks: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	trustSkillScanTestServer(client.gatewayClient, gateway)
	trustSkillScanTestServer(client.storageClient, storage)
	t.Cleanup(client.gatewayClient.CloseIdleConnections)
	t.Cleanup(client.storageClient.CloseIdleConnections)
	return client, resolver
}

func trustSkillScanTestServer(client *http.Client, server *httptest.Server) {
	config := client.Transport.(*http.Transport).TLSClientConfig
	if config.RootCAs == nil {
		config.RootCAs = x509.NewCertPool()
	}
	config.RootCAs.AddCert(server.Certificate())
}

func writeSkillScanTestJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Error("failed to serve fixture response")
	}
}
