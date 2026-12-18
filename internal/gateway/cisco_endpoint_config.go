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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
)

const (
	endpointConfigPath     = "/api/v2/defenseclaw/endpoint-config"
	endpointConfigTimeout  = 10 * time.Second
	endpointConfigMaxBytes = 16 << 10
)

type aidEndpointConfig struct {
	origin     string
	generation string
	aoProxy    string
}

func fetchAIDEndpointConfig(ctx context.Context, client *http.Client, provider cloudreg.Provider, origin string) (aidEndpointConfig, error) {
	requestOrigin := config.CiscoAIDefenseEndpointOrigin(origin)
	if err := config.ValidateAIDefenseEndpoint(requestOrigin); err != nil || strings.ContainsAny(requestOrigin, "?#%") {
		return aidEndpointConfig{}, errors.New("invalid AI Defense config origin")
	}
	token, err := provider.Token(ctx)
	if err != nil || strings.TrimSpace(token) == "" {
		return aidEndpointConfig{}, errors.New("CMID token unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestOrigin+endpointConfigPath, nil)
	if err != nil {
		return aidEndpointConfig{}, errors.New("could not construct AI Defense config request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return aidEndpointConfig{}, errors.New("AI Defense config request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		provider.Invalidate()
	}
	if resp.StatusCode != http.StatusOK {
		return aidEndpointConfig{}, fmt.Errorf("AI Defense config returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, endpointConfigMaxBytes+1))
	if err != nil || len(data) > endpointConfigMaxBytes {
		return aidEndpointConfig{}, errors.New("could not read bounded AI Defense config response")
	}
	var wire struct {
		TenantType string `json:"tenant_type"`
		AOProxy    string `json:"otel_proxy_endpoint"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return aidEndpointConfig{}, errors.New("invalid AI Defense config response")
	}
	result := aidEndpointConfig{origin: origin}
	switch wire.TenantType {
	case "AID_1_0":
	case "AID_2_0":
		result.generation = config.AIDefenseGeneration2
	default:
		return aidEndpointConfig{}, errors.New("unrecognized AI Defense tenant type")
	}
	if result.generation == config.AIDefenseGeneration2 && wire.AOProxy != "" {
		proxy, err := url.Parse(wire.AOProxy)
		if err != nil || !strings.HasSuffix(strings.ToLower(proxy.Hostname()), ".cisco.com") {
			return aidEndpointConfig{}, errors.New("invalid AI Defense OTEL proxy origin")
		}
		var validated config.CiscoAIDefenseConfig
		validated.SetAOProxyEndpoint(wire.AOProxy)
		if validated.AOProxyEndpoint() == "" {
			return aidEndpointConfig{}, errors.New("invalid AI Defense OTEL proxy origin")
		}
		result.aoProxy = validated.AOProxyEndpoint()
	}
	return result, nil
}

func (m *ConfigManager) applyAIDEndpointConfig(next *config.Config, env config.EnvConfig) {
	remote := m.aidEndpointConfig.Load()
	if remote == nil || !next.SecureClientIntegration() ||
		next.CiscoAIDefense.ConfigPollInterval() <= 0 || remote.origin != next.CiscoAIDefense.Endpoint {
		return
	}
	if !env.AIDefenseGenerationSet {
		next.CiscoAIDefense.SetAIDefenseGeneration(remote.generation)
	}
	if !env.AOProxyEndpointSet {
		next.CiscoAIDefense.SetAOProxyEndpoint(remote.aoProxy)
	}
}

func (s *Sidecar) runAIDEndpointConfigPoller(ctx context.Context) {
	m := s.configMgr
	client := &http.Client{Timeout: endpointConfigTimeout, CheckRedirect: refuseInspectRedirect}
	for ctx.Err() == nil {
		current := m.Current()
		interval := current.CiscoAIDefense.ConfigPollInterval()
		if current.SecureClientIntegration() && interval > 0 && !m.EnvConfigRejected() {
			s.pollAIDEndpointConfig(ctx, client, current.CiscoAIDefense.Endpoint)
		}
		if interval <= 0 {
			select {
			case <-ctx.Done():
			case <-m.aidEndpointConfigWake:
			}
			continue
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
		case <-m.aidEndpointConfigWake:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (s *Sidecar) pollAIDEndpointConfig(ctx context.Context, client *http.Client, origin string) {
	m := s.configMgr
	requestCtx, cancel := context.WithTimeout(ctx, endpointConfigTimeout)
	defer cancel()
	provider, err := s.ensureCMIDProvider(requestCtx)
	if err != nil {
		return
	}
	result, err := fetchAIDEndpointConfig(requestCtx, client, provider, origin)
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[config] AI Defense endpoint config poll failed: %v\n", err)
		}
		return
	}
	current := m.Current()
	if ctx.Err() != nil || !current.SecureClientIntegration() || current.CiscoAIDefense.Endpoint != origin ||
		current.CiscoAIDefense.ConfigPollInterval() <= 0 || m.EnvConfigRejected() {
		return
	}
	previous := m.aidEndpointConfig.Load()
	if previous != nil && *previous == result {
		return
	}
	m.aidEndpointConfig.Store(&result)
	if err := m.Reload(ctx, "aid_endpoint_config"); err != nil {
		m.aidEndpointConfig.CompareAndSwap(&result, previous)
		return
	}
	if !current.AIDefense2() && m.Current().AIDefense2() {
		// The provider observes device identity only after the 2.0 gate is active.
		// The cached token can resolve inventory before the next poll or hook.
		_, _ = provider.Token(requestCtx)
	}
}
