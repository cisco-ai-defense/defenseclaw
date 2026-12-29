// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"

	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

type endpointConfigTestProvider struct{}

func (endpointConfigTestProvider) Token(context.Context) (string, error) { return "test-token", nil }
func (endpointConfigTestProvider) Refresh(context.Context) error         { return nil }
func (endpointConfigTestProvider) Invalidate()                           {}

func TestFetchAIDEndpointConfig(t *testing.T) {
	const proxy = "https://otel.example.cisco.com"
	for _, tc := range []struct {
		name, body, generation, aoProxy, killSwitch string
		unknownTenant, invalidProxy                 bool
	}{
		{name: "AID 2.0", body: `{"tenant_type":"AID_2_0","otlp_endpoint":"https://otel.example.cisco.com"}`, generation: config.AIDefenseGeneration2, aoProxy: proxy},
		{name: "AID 1.0", body: `{"tenant_type":"AID_1_0"}`},
		{name: "unknown tenant", body: `{"tenant_type":"2"}`, unknownTenant: true},
		{name: "missing tenant with valid proxy", body: `{"otlp_endpoint":"https://otel.example.cisco.com"}`, unknownTenant: true, aoProxy: proxy},
		{name: "wrong tenant type with valid proxy", body: `{"tenant_type":2,"otlp_endpoint":"https://otel.example.cisco.com"}`, unknownTenant: true, aoProxy: proxy},
		{name: "cleartext proxy", body: `{"tenant_type":"AID_2_0","otlp_endpoint":"http://evil.example"}`, generation: config.AIDefenseGeneration2, invalidProxy: true},
		{name: "invalid proxy type", body: `{"tenant_type":"AID_2_0","otlp_endpoint":false}`, generation: config.AIDefenseGeneration2, invalidProxy: true},
		{name: "quarantine stays outside bootstrap", body: `{"tenant_type":"AID_2_0","kill_switch":{"directives":[]}}`, generation: config.AIDefenseGeneration2, killSwitch: `{"directives":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: ciscoRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v2/defenseclaw/config" ||
					r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("unexpected config request")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			const origin = "https://inspect.example.cisco.com"
			got, err := fetchAIDEndpointConfig(t.Context(), client, endpointConfigTestProvider{}, origin)
			want := aidEndpointConfig{
				origin: origin, generation: tc.generation, aoProxy: tc.aoProxy,
				unknownGeneration: tc.unknownTenant, invalidAOProxy: tc.invalidProxy,
			}
			if err != nil || got.aidEndpointConfig != want || string(got.killSwitch) != tc.killSwitch {
				t.Fatalf("config = %+v, err = %v, want %+v", got, err, want)
			}
		})
	}
}

func TestFetchAIDEndpointConfigRejectsDuplicateDirectiveFields(t *testing.T) {
	manager, _, _ := newAIDEndpointConfigManager(t)
	client := &http.Client{Transport: ciscoRoundTripFunc(func(*http.Request) (*http.Response, error) {
		body := `{"tenant_type":"AID_2_0","kill_switch":{"directives":[]},"kill_switch":null}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	if _, err := fetchAIDEndpointConfig(t.Context(), client, endpointConfigTestProvider{}, manager.Current().CiscoAIDefense.Endpoint); err == nil {
		t.Fatal("duplicate config response field was accepted")
	}
}

func TestFetchAIDEndpointConfigResponseSize(t *testing.T) {
	const prefix = `{"tenant_type":"AID_2_0","extra":"`
	const suffix = `"}`
	for _, size := range []int{endpointConfigMaxBytes, endpointConfigMaxBytes + 1} {
		body := prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix
		client := &http.Client{Transport: ciscoRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		result, err := fetchAIDEndpointConfig(t.Context(), client, endpointConfigTestProvider{}, "https://inspect.example.cisco.com")
		if size == endpointConfigMaxBytes+1 {
			if err == nil {
				t.Fatal("oversized config response accepted")
			}
		} else if err != nil || result.generation != config.AIDefenseGeneration2 {
			t.Fatalf("config within size limit was not accepted: %+v %v", result, err)
		}
	}
}

func TestAIDEndpointConfigGenerationPersistsAcrossFailedStartupPoll(t *testing.T) {
	m, _, _ := newAIDEndpointConfigManager(t)
	dataDir := t.TempDir()
	m.restoreAIDEndpointGeneration(dataDir)
	origin := m.Current().CiscoAIDefense.Endpoint
	initial := aidEndpointConfig{origin: origin, generation: config.AIDefenseGeneration2, aoProxy: "https://otel.example.cisco.com"}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), initial, 0); err != nil {
		t.Fatal(err)
	}
	restarted, _, _ := newAIDEndpointConfigManager(t)
	restarted.restoreAIDEndpointGeneration(dataDir)
	if err := restarted.Reload(t.Context(), "startup"); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: ciscoRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
	})}
	sidecar := &Sidecar{configMgr: restarted, cmidProviderInst: endpointConfigTestProvider{}}
	if sidecar.pollAIDEndpointConfig(t.Context(), client, origin) {
		t.Fatal("unavailable API reported success")
	}
	if current := restarted.Current(); !current.AIDefense2() || current.CiscoAIDefense.AOProxyEndpoint() != "" {
		t.Fatalf("restart: aid2=%v proxy=%q", current.AIDefense2(), current.CiscoAIDefense.AOProxyEndpoint())
	}
	if _, err := restarted.acceptAIDEndpointConfig(t.Context(), aidEndpointConfig{origin: origin}, 0); err != nil {
		t.Fatal(err)
	}
	restarted3, _, _ := newAIDEndpointConfigManager(t)
	restarted3.restoreAIDEndpointGeneration(dataDir)
	if got := restarted3.aidEndpointConfig.Load(); got == nil || got.generation != "" {
		t.Fatalf("AID 1.0 response did not replace saved generation: %+v", got)
	}
}

func TestAIDEndpointConfigRestoreKeepsConfiguredEndpointIdentity(t *testing.T) {
	const endpoint = "https://inspect.example.cisco.com/api/v1"
	configure := func(m *ConfigManager, path string, raw []byte) {
		t.Helper()
		raw = append(raw, []byte("\ncisco_ai_defense:\n  endpoint: "+endpoint+"\n")...)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := m.Reload(t.Context(), "config_yaml"); err != nil {
			t.Fatal(err)
		}
	}
	m, path, raw := newAIDEndpointConfigManager(t)
	configure(m, path, raw)
	dataDir := t.TempDir()
	m.restoreAIDEndpointGeneration(dataDir)
	result := aidEndpointConfig{origin: endpoint, generation: config.AIDefenseGeneration2}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), result, m.aidEndpointConfigEpoch); err != nil {
		t.Fatal(err)
	}
	restarted, path, raw := newAIDEndpointConfigManager(t)
	restarted.restoreAIDEndpointGeneration(dataDir)
	configure(restarted, path, raw)
	if cfg := restarted.Current(); !cfg.AIDefense2() || cfg.CiscoAIDefense.Endpoint != endpoint {
		t.Fatalf("startup cfg: aid2=%v endpoint=%q", cfg.AIDefense2(), cfg.CiscoAIDefense.Endpoint)
	}
}

func TestAIDEndpointConfigDoesNotSaveWhenAcceptedAVCDisappears(t *testing.T) {
	m, path, _ := newAIDEndpointConfigManager(t)
	m.health = NewSidecarHealth()
	t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
	envPath := filepath.Join(filepath.Dir(path), "env_config.json")
	m.SetEnvConfigPath(envPath)
	m.restoreAIDEndpointGeneration(t.TempDir())
	origin := m.Current().CiscoAIDefense.Endpoint
	const proxy = "https://otel.example.cisco.com"
	writeAVC := func() {
		t.Helper()
		body := fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q}`, origin)
		if err := os.WriteFile(envPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := m.Reload(t.Context(), "valid_avc"); err != nil {
			t.Fatal(err)
		}
	}
	writeAVC()
	before := aidEndpointConfig{origin: origin, generation: config.AIDefenseGeneration2, aoProxy: proxy}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), before, m.aidEndpointConfigEpoch); err != nil {
		t.Fatal(err)
	}
	savedBefore, err := os.ReadFile(m.aidEndpointGenerationPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(envPath); err != nil {
		t.Fatal(err)
	}
	after := aidEndpointConfig{origin: origin}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), after, m.aidEndpointConfigEpoch); !errors.Is(err, config.ErrEnvConfigMissing) {
		t.Fatalf("poll should fail while AVC is absent: %v", err)
	}
	health := m.health.Snapshot().Config
	if health.State != StateError || !strings.Contains(health.LastError, "env_config overlay disappeared") ||
		health.Details["reason"] != endpointConfigReloadReason {
		t.Fatalf("rejected poll missing from config health: %+v", health)
	}
	savedAfter, err := os.ReadFile(m.aidEndpointGenerationPath)
	if err != nil || string(savedAfter) != string(savedBefore) {
		t.Fatalf("saved generation changed: %q, err=%v", savedAfter, err)
	}
	if remote := m.aidEndpointConfig.Load(); remote == nil || *remote != before {
		t.Fatalf("cached response changed: %+v", remote)
	}
	if cfg := m.Current(); !cfg.AIDefense2() || cfg.CiscoAIDefense.AOProxyEndpoint() != proxy {
		t.Fatal("runtime should retain the last accepted settings")
	}
	writeAVC()
	if _, err := m.acceptAIDEndpointConfig(t.Context(), after, m.aidEndpointConfigEpoch); err != nil || m.Current().AIDefense2() {
		t.Fatalf("poll should apply after AVC recovers: %v", err)
	}
	if health := m.health.Snapshot().Config; health.State != StateRunning || health.LastError != "" {
		t.Fatalf("successful reload did not clear config health: %+v", health)
	}
}

func TestAIDEndpointConfigInvalidatesSavedGeneration(t *testing.T) {
	for _, change := range []struct {
		name string
		yaml string
	}{
		{"polling disabled", "cisco_ai_defense:\n  config_poll_interval_seconds: 0\n"},
		{"origin changed", "cisco_ai_defense:\n  endpoint: https://other.example.cisco.com\n"},
	} {
		t.Run(change.name, func(t *testing.T) {
			m, path, raw := newAIDEndpointConfigManager(t)
			m.restoreAIDEndpointGeneration(t.TempDir())
			result := aidEndpointConfig{origin: m.Current().CiscoAIDefense.Endpoint, generation: config.AIDefenseGeneration2}
			if _, err := m.acceptAIDEndpointConfig(t.Context(), result, 0); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(raw, []byte("\n"+change.yaml)...), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := m.Reload(t.Context(), change.name); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(m.aidEndpointGenerationPath); !errors.Is(err, os.ErrNotExist) ||
				m.aidEndpointConfig.Load() != nil || m.Current().AIDefense2() {
				t.Fatalf("saved API generation survived invalidation: stat=%v aid2=%v", err, m.Current().AIDefense2())
			}
		})
	}
}

func TestAIDEndpointConfigRecoveryWakesPoller(t *testing.T) {
	m, path, _ := newAIDEndpointConfigManager(t)
	t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
	envPath := filepath.Join(filepath.Dir(path), "env_config.json")
	m.SetEnvConfigPath(envPath)
	m.aidEndpointConfigWake = make(chan struct{}, 1)
	if err := os.WriteFile(envPath, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = m.Reload(t.Context(), "invalid_avc")
	if !m.EnvConfigRejected() {
		t.Fatal("malformed AVC config was not rejected")
	}
	body := fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q}`, m.Current().CiscoAIDefense.Endpoint)
	if err := os.WriteFile(envPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(t.Context(), "valid_avc_same_origin"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.aidEndpointConfigWake:
	default:
		t.Fatal("recovery at the same origin did not wake the API poller")
	}
}

func TestReloadAIDEndpointConfigWithAVCOverride(t *testing.T) {
	restoreGatewayProcessPosture(t)
	t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
	dir := t.TempDir()
	path := filepath.Join(dir, config.DefaultConfigName)
	writeConfigForManagerTest(t, path, dir, "observe")
	candidate, err := config.LoadRuntimeV8File(path)
	if err != nil {
		t.Fatal(err)
	}
	setSecureClient := func(cfg *config.Config) {
		cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
		cfg.Enterprise.Profile = managed.ProfileSecureClient
	}
	setSecureClient(candidate)
	m := newConfigManagerWithSnapshot(path, candidate, nil, nil, "",
		func(context.Context, *config.Config, *config.Config, ConfigDiff, configReloadSource) error {
			return nil
		})
	load := m.loadSnapshot
	m.loadSnapshot = func(path string, raw []byte) (*config.Config, error) {
		cfg, err := load(path, raw)
		if err == nil {
			setSecureClient(cfg)
		}
		return cfg, err
	}
	envPath := filepath.Join(dir, "env_config.json")
	m.SetEnvConfigPath(envPath)
	const bootstrapProxy = "https://otel.example.cisco.com"
	m.aidEndpointConfig.Store(&aidEndpointConfig{origin: candidate.CiscoAIDefense.Endpoint, generation: config.AIDefenseGeneration2, aoProxy: bootstrapProxy})
	assertConfig := func(endpoint string, aid2 bool, proxy string) {
		t.Helper()
		if err := m.Reload(t.Context(), "test_endpoint_config"); err != nil {
			t.Fatal(err)
		}
		cfg := m.Current()
		if cfg.CiscoAIDefense.Endpoint != endpoint || cfg.AIDefense2() != aid2 || cfg.CiscoAIDefense.AOProxyEndpoint() != proxy {
			t.Fatalf("effective config = %q, %v, %q, want %q, %v, %q",
				cfg.CiscoAIDefense.Endpoint, cfg.AIDefense2(), cfg.CiscoAIDefense.AOProxyEndpoint(), endpoint, aid2, proxy)
		}
	}
	if got := candidate.CiscoAIDefense.ConfigPollInterval(); got != 5*time.Minute {
		t.Fatalf("default polling interval = %s", got)
	}
	assertConfig(candidate.CiscoAIDefense.Endpoint, true, bootstrapProxy)
	const avcOrigin = "https://inspect.example.cisco.com"
	writeEnv := func(data string) {
		t.Helper()
		if err := os.WriteFile(envPath, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeEnv(fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q}`, avcOrigin))
	assertConfig(avcOrigin, false, "")
	m.aidEndpointConfig.Store(&aidEndpointConfig{origin: avcOrigin, generation: config.AIDefenseGeneration2, aoProxy: bootstrapProxy})
	assertConfig(avcOrigin, true, bootstrapProxy)
	writeEnv(fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q,"ai_defense_generation":"1","cisco_ai_defense_otel_proxy_endpoint":""}`, avcOrigin))
	assertConfig(avcOrigin, false, "")
	writeEnv(fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q,"cisco_ai_defense_otel_proxy_endpoint":"http://localhost:4318"}`, avcOrigin))
	assertConfig(avcOrigin, true, "http://127.0.0.1:4318")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, []byte("cisco_ai_defense:\n  config_poll_interval_seconds: 0\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	assertConfig(avcOrigin, false, "http://127.0.0.1:4318")
	if got := m.Current().CiscoAIDefense.ConfigPollInterval(); got != 0 {
		t.Fatalf("disabled polling interval = %s", got)
	}
}

// newAIDEndpointConfigManager keeps these tests on the production reload path
// while avoiding machine-specific Secure Client enrollment and CMID discovery.
func newAIDEndpointConfigManager(t *testing.T) (*ConfigManager, string, []byte) {
	t.Helper()
	restoreGatewayProcessPosture(t)
	dir := t.TempDir()
	path := filepath.Join(dir, config.DefaultConfigName)
	writeConfigForManagerTest(t, path, dir, "observe")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := config.LoadRuntimeV8File(path)
	if err != nil {
		t.Fatal(err)
	}
	setSecureClient := func(cfg *config.Config) {
		cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
		cfg.Enterprise.Profile = managed.ProfileSecureClient
	}
	setSecureClient(candidate)
	m := newConfigManagerWithSnapshot(path, candidate, nil, nil, "",
		func(context.Context, *config.Config, *config.Config, ConfigDiff, configReloadSource) error {
			return nil
		})
	load := m.loadSnapshot
	m.loadSnapshot = func(path string, raw []byte) (*config.Config, error) {
		cfg, err := load(path, raw)
		if err == nil {
			setSecureClient(cfg)
		}
		return cfg, err
	}
	return m, path, raw
}

func TestDisableAIDEndpointConfigWithUnavailableAVC(t *testing.T) {
	const proxy = "https://otel.example.cisco.com"
	for _, avcFailure := range []string{"missing", "malformed"} {
		for _, tc := range []struct {
			name      string
			avcFields string
			wantAID2  bool
			wantProxy string
		}{
			{name: "API only"},
			{name: "explicit generation", avcFields: `,"ai_defense_generation":"2"`, wantAID2: true},
			{name: "explicit proxy", avcFields: `,"cisco_ai_defense_otel_proxy_endpoint":"` + proxy + `"`, wantProxy: proxy},
		} {
			t.Run(avcFailure+"/"+tc.name, func(t *testing.T) {
				t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
				m, path, raw := newAIDEndpointConfigManager(t)
				origin := m.Current().CiscoAIDefense.Endpoint
				envPath := filepath.Join(filepath.Dir(path), "env_config.json")
				m.SetEnvConfigPath(envPath)
				writeAVC := func(body string) {
					t.Helper()
					if err := os.WriteFile(envPath, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := m.Reload(t.Context(), "avc_test"); err != nil {
						t.Fatal(err)
					}
				}
				writeAVC(fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q}`, origin))
				bootstrap := aidEndpointConfig{origin: origin, generation: config.AIDefenseGeneration2, aoProxy: proxy}
				if _, err := m.acceptAIDEndpointConfig(t.Context(), bootstrap, 0); err != nil {
					t.Fatal(err)
				}
				// Valid AVC can take ownership of the same effective value without a runtime change.
				writeAVC(fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q%s}`, origin, tc.avcFields))
				if avcFailure == "missing" {
					if err := os.Remove(envPath); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(envPath, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := m.Reload(t.Context(), "avc_unavailable"); err != nil {
					t.Fatal(err)
				}
				if current := m.Current(); !current.AIDefense2() || current.CiscoAIDefense.AOProxyEndpoint() != proxy {
					t.Fatal("unavailable AVC changed the active bootstrap while polling was enabled")
				}
				if err := os.WriteFile(path, append(raw, []byte("cisco_ai_defense:\n  config_poll_interval_seconds: 0\n")...), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := m.Reload(t.Context(), "disable_poll"); err != nil {
					t.Fatal(err)
				}
				current := m.Current()
				if current.CiscoAIDefense.Endpoint != origin || current.AIDefense2() != tc.wantAID2 ||
					current.CiscoAIDefense.AOProxyEndpoint() != tc.wantProxy || m.aidEndpointConfig.Load() != nil {
					t.Fatalf("disable left endpoint=%q, AID 2.0=%v, proxy=%q or cached API settings",
						current.CiscoAIDefense.Endpoint, current.AIDefense2(), current.CiscoAIDefense.AOProxyEndpoint())
				}
			})
		}
	}
}

func TestAIDEndpointConfigDiscardsInFlightResponseAcrossReload(t *testing.T) {
	for _, change := range []string{"disable", "disable and reenable", "origin"} {
		t.Run(change, func(t *testing.T) {
			t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
			m, path, raw := newAIDEndpointConfigManager(t)
			origin := m.Current().CiscoAIDefense.Endpoint
			initial := aidEndpointConfig{origin: origin, generation: config.AIDefenseGeneration2, aoProxy: "https://old.example.cisco.com"}
			if _, err := m.acceptAIDEndpointConfig(t.Context(), initial, 0); err != nil {
				t.Fatal(err)
			}
			started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			client := &http.Client{Transport: ciscoRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"tenant_type":"AID_2_0","otlp_endpoint":"https://new.example.cisco.com"}`))}, nil
			})}
			s := &Sidecar{configMgr: m, cmidProviderInst: endpointConfigTestProvider{}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				defer close(done)
				s.pollAIDEndpointConfig(ctx, client, origin)
			}()
			<-started
			if change == "origin" {
				envPath := filepath.Join(filepath.Dir(path), "env_config.json")
				m.SetEnvConfigPath(envPath)
				if err := os.WriteFile(envPath, []byte(`{"cisco_ai_defense_endpoint":"https://other.example.cisco.com"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, append(append([]byte(nil), raw...), []byte("cisco_ai_defense:\n  config_poll_interval_seconds: 0\n")...), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := m.Reload(t.Context(), "invalidate_poll"); err != nil {
				t.Fatal(err)
			}
			if change == "disable and reenable" {
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := m.Reload(t.Context(), "reenable_poll"); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			<-done
			if cached := m.aidEndpointConfig.Load(); cached != nil {
				t.Fatalf("in-flight response repopulated invalidated cache: %+v", cached)
			}
			if cfg := m.Current(); cfg.AIDefense2() || cfg.CiscoAIDefense.AOProxyEndpoint() != "" {
				t.Fatal("in-flight response restored API-derived runtime settings")
			}
		})
	}
}

func TestAIDEndpointConfigPublicationAndRollbackSerializeWithWatcher(t *testing.T) {
	m, path, raw := newAIDEndpointConfigManager(t)
	initial := aidEndpointConfig{origin: m.Current().CiscoAIDefense.Endpoint, generation: config.AIDefenseGeneration2, aoProxy: "https://old.example.cisco.com"}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), initial, 0); err != nil {
		t.Fatal(err)
	}
	next := initial
	next.aoProxy = "https://new.example.cisco.com"
	entered, release := make(chan struct{}), make(chan struct{})
	refusal := fmt.Errorf("test apply refused")
	m.applySnapshot = func(_ context.Context, _, cfg *config.Config, _ ConfigDiff, _ configReloadSource) error {
		if cfg.CiscoAIDefense.AOProxyEndpoint() == next.aoProxy {
			close(entered)
			<-release
			return refusal
		}
		return nil
	}
	pollDone := make(chan error, 1)
	go func() {
		_, err := m.acceptAIDEndpointConfig(t.Context(), next, 0)
		pollDone <- err
	}()
	<-entered
	watcherDone := make(chan error, 1)
	observed := make(chan aidEndpointConfig, 1)
	go func() {
		watcherDone <- m.reload(t.Context(), "watcher", false, func() (bool, error) {
			observed <- *m.aidEndpointConfig.Load()
			return true, nil
		})
	}()
	close(release)
	if err := <-pollDone; err != refusal {
		t.Fatalf("poll error = %v, want apply refusal", err)
	}
	if err := <-watcherDone; err != nil {
		t.Fatal(err)
	}
	if got := <-observed; got != initial {
		t.Fatalf("watcher observed uncommitted response: %+v", got)
	}
	if got := m.aidEndpointConfig.Load(); got == nil || *got != initial {
		t.Fatalf("failed transaction did not restore previous response: %+v", got)
	}
	// Once accepted, a later failing watcher cannot roll the response back.
	m.applySnapshot = func(context.Context, *config.Config, *config.Config, ConfigDiff, configReloadSource) error {
		return nil
	}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), next, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("config_version: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(t.Context(), "malformed_watcher"); err == nil {
		t.Fatal("malformed watcher config was accepted")
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(t.Context(), "repaired_watcher"); err != nil {
		t.Fatal(err)
	}
	if got := m.aidEndpointConfig.Load(); got == nil || *got != next || m.Current().CiscoAIDefense.AOProxyEndpoint() != next.aoProxy {
		t.Fatal("watcher failure or repair reverted an accepted response")
	}
}

func TestAIDEndpointConfigRejectsIneligibleResults(t *testing.T) {
	for _, reason := range []string{"OSS", "standalone", "disabled", "rejected AVC", "canceled", "wrong origin", "stale epoch"} {
		t.Run(reason, func(t *testing.T) {
			m, _, _ := newAIDEndpointConfigManager(t)
			cfg := m.Current()
			result := aidEndpointConfig{origin: cfg.CiscoAIDefense.Endpoint, generation: config.AIDefenseGeneration2}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch reason {
			case "OSS":
				cfg.DeploymentMode = ""
			case "standalone":
				cfg.Enterprise.Profile = managed.ProfileStandalone
			case "disabled":
				zero := 0
				cfg.CiscoAIDefense.ConfigPollIntervalSeconds = &zero
			case "rejected AVC":
				m.envConfigRejected.Store(true)
			case "canceled":
				cancel()
			case "wrong origin":
				result.origin = "https://other.example.cisco.com"
			case "stale epoch":
				m.aidEndpointConfigEpoch++
			}
			m.current.Store(cfg)
			m.applySnapshot = func(context.Context, *config.Config, *config.Config, ConfigDiff, configReloadSource) error {
				t.Error("ineligible result invoked runtime apply")
				return nil
			}
			if activated, err := m.acceptAIDEndpointConfig(ctx, result, 0); err != nil || activated || m.aidEndpointConfig.Load() != nil {
				t.Fatalf("ineligible result accepted: activated=%v err=%v", activated, err)
			}
		})
	}
}

func TestAIDEndpointConfigOmittedProxyRetainsCurrent(t *testing.T) {
	m, _, _ := newAIDEndpointConfigManager(t)
	origin := m.Current().CiscoAIDefense.Endpoint
	const proxy = "https://otel.example.cisco.com"
	initial := aidEndpointConfig{origin: origin, generation: config.AIDefenseGeneration2, aoProxy: proxy}
	if _, err := m.acceptAIDEndpointConfig(t.Context(), initial, 0); err != nil {
		t.Fatal(err)
	}
	s := &Sidecar{configMgr: m, cmidProviderInst: endpointConfigTestProvider{}}
	for _, response := range []struct {
		body  string
		aid2  bool
		proxy string
	}{
		{`{"tenant_type":"AID_2_0","future_setting":true}`, true, proxy},
		{`{"tenant_type":"AID_1_0"}`, false, proxy},
		{`{"tenant_type":"AID_2_0"}`, true, proxy},
		{`{"tenant_type":"AID_2_0","otlp_endpoint":"http://evil.example"}`, true, ""},
		{`{"tenant_type":false}`, true, ""},
	} {
		client := &http.Client{Transport: ciscoRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(response.body))}, nil
		})}
		s.pollAIDEndpointConfig(t.Context(), client, origin)
		cfg := m.Current()
		if cfg.AIDefense2() != response.aid2 || cfg.CiscoAIDefense.AOProxyEndpoint() != response.proxy {
			t.Fatalf("response %s changed retained proxy or tenant generation: aid2=%v proxy=%q", response.body, cfg.AIDefense2(), cfg.CiscoAIDefense.AOProxyEndpoint())
		}
	}
}
