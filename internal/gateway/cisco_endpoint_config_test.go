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
		name, body, generation, aoProxy string
		reject                          bool
	}{
		{name: "AID 2.0", body: `{"tenant_type":"AID_2_0","otel_proxy_endpoint":"https://otel.example.cisco.com"}`, generation: config.AIDefenseGeneration2, aoProxy: proxy},
		{name: "AID 2.0 without AO", body: `{"tenant_type":"AID_2_0"}`, generation: config.AIDefenseGeneration2},
		{name: "AID 1.0", body: `{"tenant_type":"AID_1_0"}`},
		{name: "unknown type", body: `{"tenant_type":"2"}`, reject: true},
		{name: "loopback proxy", body: `{"tenant_type":"AID_2_0","otel_proxy_endpoint":"http://localhost:4318"}`, reject: true},
		{name: "cleartext proxy", body: `{"tenant_type":"AID_2_0","otel_proxy_endpoint":"http://otel.example.cisco.com"}`, reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: ciscoRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != endpointConfigPath ||
					r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("unexpected config request")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			got, err := fetchAIDEndpointConfig(t.Context(), client, endpointConfigTestProvider{}, "https://inspect.example.cisco.com")
			if (err != nil) != tc.reject {
				t.Fatalf("fetch error = %v, want rejection %v", err, tc.reject)
			}
			if got.generation != tc.generation || got.aoProxy != tc.aoProxy {
				t.Fatalf("config = %+v", got)
			}
		})
	}
}

func TestReloadAIDEndpointConfigWithAVCOverride(t *testing.T) {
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
