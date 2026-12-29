// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

type aidQuarantineFixtureProvider struct {
	endpointConfigTestProvider
	token string
}

func (p aidQuarantineFixtureProvider) Token(context.Context) (string, error) { return p.token, nil }

type aidQuarantineFixtureStore struct {
	state      []byte
	projection agentquarantine.HookProjection
	published  bool
}

func (s *aidQuarantineFixtureStore) LoadState() ([]byte, error) {
	if s.state == nil {
		return nil, os.ErrNotExist
	}
	return s.state, nil
}

func (s *aidQuarantineFixtureStore) WriteState(data []byte) error {
	s.state = append(s.state[:0], data...)
	return nil
}

func (s *aidQuarantineFixtureStore) HasExistingProjection() (bool, error) { return s.published, nil }

func (s *aidQuarantineFixtureStore) PublishProjection(p agentquarantine.HookProjection) error {
	s.projection, s.published = p, true
	return nil
}

func (s *aidQuarantineFixtureStore) ReadProjection() (agentquarantine.HookProjection, error) {
	return s.projection, nil
}

func TestAIDQuarantinePollEngageReleaseAndStatus(t *testing.T) {
	installCorrelationHMACForTest(t)
	previousOS := secureClientQuarantineHostOS
	secureClientQuarantineHostOS = func() string { return "darwin" }
	t.Cleanup(func() { secureClientQuarantineHostOS = previousOS })

	manager, configPath, originalConfig := newAIDEndpointConfigManager(t)
	origin := manager.Current().CiscoAIDefense.Endpoint
	device := agentquarantine.Enrollment{TenantID: "test-tenant", CMID: "Test-Device"}
	// The mock endpoint accepts this fixture credential. No real token is used.
	claim := []byte(fmt.Sprintf(`{"UCID":%q}`, device.CMID))
	token := "v2.public." + base64.RawURLEncoding.EncodeToString(append(claim, make([]byte, 64)...))
	sidecar := &Sidecar{configMgr: manager, cmidProviderInst: aidQuarantineFixtureProvider{token: token}}
	store := &aidQuarantineFixtureStore{}
	applier, err := agentquarantine.NewDirectiveApplier(store, device)
	if err != nil {
		t.Fatal(err)
	}
	if err := applier.ReconcileVerified(); err != nil {
		t.Fatal(err)
	}

	api := managedHookServer(&stubAIDInspector{verdict: &ScanVerdict{Action: "allow", Severity: "NONE", Scanner: "ai-defense"}})
	api.scannerCfg.Enterprise.Profile = managed.ProfileSecureClient
	api.scannerCfg.Gateway.Token = "test-gateway"
	api.scannerCfg.Guardrail.Mode = "observe"
	api.scannerCfg.ClaudeCode.Enabled = true
	api.scannerCfg.Codex.Enabled = true
	registry := connector.NewRegistry()
	registry.RegisterBuiltin(connector.NewClaudeCodeConnector())
	registry.RegisterBuiltin(connector.NewCodexConnector())
	api.SetConnectorRegistry(registry)
	api.SetHookAPITokens(map[string]string{"claudecode": "test-claude", "codex": "test-codex"})
	api.secureClientQuarantineProjection = func() (agentquarantine.HookProjection, bool) { return store.projection, true }
	mux := http.NewServeMux()
	api.registerConnectorHookRoutes(mux, api.tokenAuth)
	assertActions := func(targetAction string) {
		t.Helper()
		for _, hook := range []struct{ path, token, want string }{
			{"claude-code", "test-claude", targetAction},
			{"codex", "test-codex", "allow"},
		} {
			for _, session := range []string{"test-session-one", "test-session-two"} {
				body := fmt.Sprintf(`{"hook_event_name":"UserPromptSubmit","session_id":%q,"prompt":"Explain a bookmark."}`, session)
				req := httptest.NewRequest(http.MethodPost, "/api/v1/"+hook.path+"/hook", strings.NewReader(body))
				req.RemoteAddr = "127.0.0.1:41213"
				req.Header.Set("Authorization", "Bearer "+hook.token)
				if hook.path == "codex" {
					req.Header.Set("X-DefenseClaw-Hook-Event", "UserPromptSubmit")
					req.Header.Set("X-DefenseClaw-Hook-Contract", defaultTestCodexHookContract)
				}
				recorder := httptest.NewRecorder()
				mux.ServeHTTP(recorder, req)
				var result struct{ Action, Reason string }
				if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil ||
					recorder.Code != http.StatusOK || result.Action != hook.want ||
					(result.Reason == agentquarantine.Message) != (hook.want == "block") {
					t.Fatalf("%s %s: wanted %s, got HTTP %d %s", hook.path, session, hook.want, recorder.Code, recorder.Body)
				}
			}
		}
	}

	var verified []agentquarantine.DirectiveReceipt
	var reports []aidQuarantineStatusReport
	var invalidated, rejectStatus, disableDuringStatus bool
	var configBody string
	transport := ciscoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme+"://"+req.URL.Host != origin || req.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("request escaped the bound origin or credential")
		}
		switch {
		case req.Method == http.MethodGet && req.URL.Path == endpointConfigPath:
			if invalidated {
				manager.mu.Lock()
				manager.aidEndpointConfigEpoch++
				manager.mu.Unlock()
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(configBody))}, nil
		case req.Method == http.MethodPost && req.URL.Path == aidQuarantineStatusPath:
			var report aidQuarantineStatusReport
			if err := json.NewDecoder(req.Body).Decode(&report); err != nil {
				t.Fatal(err)
			}
			if len(verified) == 0 {
				t.Fatal("status was sent before enforcement was checked")
			}
			receipt := verified[len(verified)-1]
			result := report.Enforcement
			if report.Type != aidQuarantineReportType || result.SurfaceID != receipt.SurfaceID ||
				result.Revision != int64(receipt.Revision) || result.Enabled != receipt.Engaged ||
				result.ResultID == "" || result.Sequence <= 0 {
				t.Fatalf("unexpected status for verified receipt: %+v", report)
			}
			reports = append(reports, report)
			if disableDuringStatus {
				disabled := append(append([]byte(nil), originalConfig...), []byte("\ncisco_ai_defense:\n  config_poll_interval_seconds: 0\n")...)
				if err := os.WriteFile(configPath, disabled, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := manager.Reload(t.Context(), "foreground_disable_polling"); err != nil {
					t.Fatal(err)
				}
				if req.Context().Err() == nil {
					t.Fatal("disabling polling did not cancel status delivery")
				}
				return nil, req.Context().Err()
			}
			if rejectStatus {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			}
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		default:
			t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
			return nil, nil
		}
	})
	client := &http.Client{Transport: transport}
	scope := aidQuarantineReportScope{origin: origin, enrollment: device}
	journal, err := newAIDQuarantineReportJournal(scope, aidQuarantineReportFiles{
		directory: testenv.PrivateTempDir(t), validateDirectory: safefile.ValidatePrivateDirectory, validateFile: safefile.ValidatePrivateFile,
	}, func(_ context.Context, got aidQuarantineReportScope) (string, error) {
		if got != scope {
			t.Fatalf("status credential requested for a different enrollment: %+v", got)
		}
		return token, nil
	}, client)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	nativeVerified := false
	bound := &aidQuarantineClient{
		lifetime: lifetime, scope: aidQuarantineEnrollment{origin: origin, device: device},
		applier: applier, journal: journal,
		verify: func(_ context.Context, receipt agentquarantine.DirectiveReceipt) (aidQuarantineHookEvidence, error) {
			action := "allow"
			if receipt.Engaged {
				action = "block"
			}
			assertActions(action)
			verified = append(verified, receipt)
			// Native reply verification is injected. Only the Gateway runs here.
			return aidQuarantineHookEvidence{gateway: true, native: nativeVerified}, nil
		},
	}
	const withoutCommand = `{"tenant_type":"AID_2_0"}`
	target := avcagentid.ProductSurfaceID(device.CMID, "claudecode")
	command := func(surface string, enabled bool, revision int) string {
		return fmt.Sprintf(`{"tenant_type":"AID_2_0","kill_switch":{"directives":[{"surface_id":%q,"enabled":%t,"revision":%d}]}}`, surface, enabled, revision)
	}
	poll := func(body string) {
		t.Helper()
		configBody = body
		if !sidecar.pollAIDEndpointConfig(t.Context(), client, origin) {
			t.Fatal("bootstrap config polling failed")
		}
	}

	poll(command(target, true, 7))
	assertActions("allow")
	if len(reports) != 0 {
		t.Fatal("an unbound poll accepted a directive")
	}

	sidecar.bindAIDQuarantineEnrollment(bound)
	invalidated = true
	poll(command(target, true, 7))
	invalidated = false
	poll(command(avcagentid.ProductSurfaceID("Other-Device", "claudecode"), true, 7))
	poll(strings.Replace(command(target, true, 7), `"enabled":true`, `"enabled":false,"enabled":true`, 1))
	assertActions("allow")
	if len(verified) != 0 || len(reports) != 0 {
		t.Fatal("a stale poll or foreign device command was applied")
	}

	poll(command(target, true, 7))
	if len(reports) != 1 || reports[0].Enforcement.Status != aidQuarantinePartiallyApplied {
		t.Fatalf("expected partial result after Gateway verification: %+v", reports)
	}
	engage := reports[0].Enforcement
	if engage.SurfaceID != target || engage.Revision != 7 || !engage.Enabled {
		t.Fatalf("Engage acknowledgement does not match the Config API directive: %+v", engage)
	}
	poll(withoutCommand)
	assertActions("block")
	if len(reports) != 1 {
		t.Fatal("omission changed the applied directive or repeated a delivered result")
	}

	nativeVerified, rejectStatus = true, true
	poll(command(target, false, 8))
	assertActions("allow")
	rejectStatus = false
	poll(withoutCommand)
	if len(reports) != 3 {
		t.Fatalf("expected Engage and two Release status attempts, got %d", len(reports))
	}
	release := reports[1].Enforcement
	retry := reports[2].Enforcement
	if release.SurfaceID != target || release.Revision != 8 || release.Enabled {
		t.Fatalf("Release acknowledgement does not match the Config API directive: %+v", release)
	}
	if release.Status != aidQuarantineApplied || release.ResultID != retry.ResultID ||
		release.Sequence != retry.Sequence || !release.ObservedAt.Equal(retry.ObservedAt) {
		t.Fatalf("Release retry changed its result identity: %+v vs %+v", release, retry)
	}

	disableDuringStatus = true
	poll(command(target, false, 9))
	assertActions("allow")
	if err := os.WriteFile(configPath, originalConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(t.Context(), "restore_polling"); err != nil {
		t.Fatal(err)
	}
	disableDuringStatus = false
	poll(withoutCommand)
	if len(reports) != 5 || reports[3].Enforcement.ResultID != reports[4].Enforcement.ResultID {
		t.Fatal("canceled report was not retried with the same result ID")
	}

	cancel()
	poll(command(target, true, 10))
	assertActions("allow")
	if len(reports) != 5 {
		t.Fatal("retired enrollment accepted a new directive")
	}
}
