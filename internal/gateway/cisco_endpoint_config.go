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
	endpointConfigPath          = "/api/v2/defenseclaw/config"
	endpointConfigTimeout       = 10 * time.Second
	endpointConfigMaxBytes      = 32 << 10 // Space for 64 directives and bootstrap fields.
	maxKillSwitchDirectives     = 64
	maxKillSwitchSurfaceIDBytes = 306
)

type aidEndpointConfig struct {
	origin     string
	generation string
	aoProxy    string
}

// aidEndpointConfigResponse keeps parsed directives separate from the
// bootstrap snapshot accepted by ConfigManager. Only bootstrap config takes
// part in reload and cache decisions.
type aidEndpointConfigResponse struct {
	bootstrap  aidEndpointConfig
	killSwitch *aidEndpointKillSwitch
}

type aidEndpointKillSwitch struct {
	Directives []aidEndpointKillSwitchDirective `json:"directives"`
}

type aidEndpointKillSwitchDirective struct {
	SurfaceID string `json:"surface_id"`
	Enabled   *bool  `json:"enabled"`
	Revision  int64  `json:"revision"`
}

func parseAIDEndpointKillSwitch(raw json.RawMessage) *aidEndpointKillSwitch {
	var fragment aidEndpointKillSwitch
	if len(raw) == 0 || json.Unmarshal(raw, &fragment) != nil ||
		fragment.Directives == nil || len(fragment.Directives) > maxKillSwitchDirectives {
		return nil
	}
	for _, directive := range fragment.Directives {
		if strings.TrimSpace(directive.SurfaceID) == "" ||
			len(directive.SurfaceID) > maxKillSwitchSurfaceIDBytes ||
			strings.ContainsRune(directive.SurfaceID, 0) ||
			directive.Enabled == nil || directive.Revision <= 0 {
			return nil
		}
	}
	return &fragment
}

func fetchAIDEndpointConfig(ctx context.Context, client *http.Client, provider cloudreg.Provider, origin string) (aidEndpointConfigResponse, error) {
	requestOrigin := config.CiscoAIDefenseEndpointOrigin(origin)
	if err := config.ValidateAIDefenseEndpoint(requestOrigin); err != nil || strings.ContainsAny(requestOrigin, "?#%") {
		return aidEndpointConfigResponse{}, errors.New("invalid AI Defense config origin")
	}
	token, err := provider.Token(ctx)
	if err != nil || strings.TrimSpace(token) == "" {
		return aidEndpointConfigResponse{}, errors.New("CMID token unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestOrigin+endpointConfigPath, nil)
	if err != nil {
		return aidEndpointConfigResponse{}, errors.New("could not construct AI Defense config request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return aidEndpointConfigResponse{}, errors.New("AI Defense config request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		provider.Invalidate()
	}
	if resp.StatusCode != http.StatusOK {
		return aidEndpointConfigResponse{}, fmt.Errorf("AI Defense config returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, endpointConfigMaxBytes+1))
	if err != nil || len(data) > endpointConfigMaxBytes {
		return aidEndpointConfigResponse{}, errors.New("could not read bounded AI Defense config response")
	}
	var wire struct {
		TenantType string          `json:"tenant_type"`
		AOProxy    string          `json:"otlp_endpoint"`
		KillSwitch json.RawMessage `json:"kill_switch"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return aidEndpointConfigResponse{}, errors.New("invalid AI Defense config response")
	}
	result := aidEndpointConfig{origin: origin}
	switch wire.TenantType {
	case "AID_1_0":
	case "AID_2_0":
		result.generation = config.AIDefenseGeneration2
	default:
		return aidEndpointConfigResponse{}, errors.New("unrecognized AI Defense tenant type")
	}
	if result.generation == config.AIDefenseGeneration2 && wire.AOProxy != "" {
		proxy, err := url.Parse(wire.AOProxy)
		if err != nil || !strings.HasSuffix(strings.ToLower(proxy.Hostname()), ".cisco.com") {
			return aidEndpointConfigResponse{}, errors.New("invalid AI Defense OTEL proxy origin")
		}
		var validated config.CiscoAIDefenseConfig
		validated.SetAOProxyEndpoint(wire.AOProxy)
		if validated.AOProxyEndpoint() == "" {
			return aidEndpointConfigResponse{}, errors.New("invalid AI Defense OTEL proxy origin")
		}
		result.aoProxy = validated.AOProxyEndpoint()
	}
	response := aidEndpointConfigResponse{bootstrap: result}
	if result.generation == config.AIDefenseGeneration2 {
		response.killSwitch = parseAIDEndpointKillSwitch(wire.KillSwitch)
	}
	return response, nil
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
	m.mu.Lock()
	epoch := m.aidEndpointConfigEpoch
	m.mu.Unlock()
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
	activated, err := m.acceptAIDEndpointConfig(ctx, result.bootstrap, epoch)
	if err != nil {
		return
	}
	if activated {
		// The provider observes device identity only after the 2.0 gate is active.
		// The cached token can resolve inventory before the next poll or hook.
		_, _ = provider.Token(requestCtx)
	}
}

// acceptAIDEndpointConfig publishes and applies a response in one reload
// transaction. Watchers cannot accept it before a failed poll reload rolls back,
// and an in-flight response cannot undo a disabling reload's cache invalidation.
func (m *ConfigManager) acceptAIDEndpointConfig(ctx context.Context, result aidEndpointConfig, epoch uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.Current()
	if ctx.Err() != nil || epoch != m.aidEndpointConfigEpoch ||
		!current.SecureClientIntegration() || current.CiscoAIDefense.Endpoint != result.origin ||
		current.CiscoAIDefense.ConfigPollInterval() <= 0 || m.EnvConfigRejected() {
		return false, nil
	}
	previous := m.aidEndpointConfig.Load()
	// An omitted OTLP endpoint means keep the current setting in the API
	// contract. Retain only an accepted proxy from this same origin; AVC
	// overrides still take precedence when the snapshot is applied.
	if result.aoProxy == "" && previous != nil && previous.origin == result.origin {
		result.aoProxy = previous.aoProxy
	}
	if previous != nil && *previous == result {
		return false, nil
	}
	m.aidEndpointConfig.Store(&result)
	if err := m.reloadLocked(ctx, "aid_endpoint_config", false, nil); err != nil {
		m.aidEndpointConfig.Store(previous)
		return false, err
	}
	return !current.AIDefense2() && m.Current().AIDefense2(), nil
}
