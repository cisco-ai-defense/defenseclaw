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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// A 1.0 Secure Client endpoint keeps the health body of main (issue #1092);
// a 2.0 endpoint reports its generation, where it came from, and the last poll.
func TestAIDefenseRoutingHealthOnlyOnAIDefense2(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	state := func() (string, *aidEndpointPollResult) {
		return aidGenerationSourceAPI, &aidEndpointPollResult{outcome: "accepted", at: now.Add(-90 * time.Second)}
	}
	for name, generation := range map[string]string{"absent": "", "other": "3"} {
		cfg := &config.Config{DeploymentMode: "managed_enterprise"}
		cfg.CiscoAIDefense.SetAIDefenseGeneration(generation)
		if got := aiDefenseRoutingHealth(cfg, state, now); got != nil {
			t.Fatalf("%s generation: routing = %v, want none", name, got)
		}
	}
	if got := aiDefenseRoutingHealth(nil, state, now); got != nil {
		t.Fatalf("nil config: routing = %v", got)
	}
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	got := aiDefenseRoutingHealth(cfg, state, now)
	poll, _ := got["last_config_poll"].(map[string]interface{})
	if got["aid_generation"] != "2" || got["aid_generation_source"] != "api" ||
		poll["outcome"] != "accepted" || poll["age_seconds"] != int64(90) {
		t.Fatalf("2.0 routing = %v", got)
	}
	if got := aiDefenseRoutingHealth(cfg, nil, now); got["aid_generation_source"] != "default" || got["last_config_poll"] != nil {
		t.Fatalf("2.0 routing without poller = %v", got)
	}
}

func TestAIDGenerationSourceFollowsCommittedReload(t *testing.T) {
	t.Run("api", func(t *testing.T) {
		m, _, _ := newAIDEndpointConfigManager(t)
		origin := m.Current().CiscoAIDefense.Endpoint
		result := aidEndpointConfig{origin: origin, generation: config.AIDefenseGeneration2}
		if _, err := m.acceptAIDEndpointConfig(t.Context(), result, m.aidEndpointConfigEpoch); err != nil {
			t.Fatal(err)
		}
		if source, poll := m.aidEndpointHealthState(); !m.Current().AIDefense2() || source != "api" ||
			poll == nil || poll.outcome != "accepted" {
			t.Fatalf("source = %q, poll = %+v", source, poll)
		}
	})
	t.Run("avc", func(t *testing.T) {
		m, path, _ := newAIDEndpointConfigManager(t)
		t.Setenv("DEFENSECLAW_ENV_CONFIG_SKIP_TRUST", "1")
		envPath := filepath.Join(filepath.Dir(path), "env_config.json")
		m.SetEnvConfigPath(envPath)
		body := fmt.Sprintf(`{"cisco_ai_defense_endpoint":%q,"ai_defense_generation":"2"}`, m.Current().CiscoAIDefense.Endpoint)
		if err := os.WriteFile(envPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := m.Reload(t.Context(), "valid_avc"); err != nil {
			t.Fatal(err)
		}
		if source, _ := m.aidEndpointHealthState(); !m.Current().AIDefense2() || source != "avc" {
			t.Fatalf("aid2 = %v, source = %q", m.Current().AIDefense2(), source)
		}
	})
}

func TestAIDEndpointPollRecordsFailureThenAcceptance(t *testing.T) {
	m, _, _ := newAIDEndpointConfigManager(t)
	origin := m.Current().CiscoAIDefense.Endpoint
	failing := &http.Client{Transport: ciscoRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
	})}
	sidecar := &Sidecar{configMgr: m, cmidProviderInst: endpointConfigTestProvider{}}
	if sidecar.pollAIDEndpointConfig(t.Context(), failing, origin) {
		t.Fatal("unavailable API reported success")
	}
	if _, poll := m.aidEndpointHealthState(); poll == nil || poll.outcome != "failed" {
		t.Fatalf("poll = %+v, want failed", poll)
	}
	// An unchanged response is accepted without a reload.
	unchanged := aidEndpointConfig{origin: origin}
	for range 2 {
		if _, err := m.acceptAIDEndpointConfig(t.Context(), unchanged, m.aidEndpointConfigEpoch); err != nil {
			t.Fatal(err)
		}
	}
	if _, poll := m.aidEndpointHealthState(); poll == nil || poll.outcome != "accepted" {
		t.Fatalf("poll = %+v, want accepted", poll)
	}
}

func TestAIDEndpointPollKeepsAcceptanceWhenGenerationSaveFails(t *testing.T) {
	m, _, _ := newAIDEndpointConfigManager(t)
	origin := m.Current().CiscoAIDefense.Endpoint
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m.aidEndpointGenerationPath = filepath.Join(blocker, "tenant-generation.json")
	client := &http.Client{Transport: ciscoRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"tenant_type":"AID_2_0"}`))}, nil
	})}
	sidecar := &Sidecar{configMgr: m, cmidProviderInst: endpointConfigTestProvider{}}
	if sidecar.pollAIDEndpointConfig(t.Context(), client, origin) {
		t.Fatal("a failed generation save reported success, so the write would not be retried")
	}
	if !m.Current().AIDefense2() {
		t.Fatal("accepted 2.0 response was not applied")
	}
	if _, poll := m.aidEndpointHealthState(); poll == nil || poll.outcome != "accepted" {
		t.Fatalf("poll = %+v, want accepted", poll)
	}
}
