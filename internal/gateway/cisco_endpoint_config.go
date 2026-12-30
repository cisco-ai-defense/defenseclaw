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
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const (
	endpointConfigReloadReason = "aid_endpoint_config"
	endpointConfigPath         = "/api/v2/defenseclaw/config"
	endpointConfigTimeout      = 10 * time.Second
	endpointConfigMaxBytes     = 32 << 10 // Includes optional fields sent by the Config API.
	endpointConfigRetry        = 15 * time.Second
)

type aidEndpointConfig struct {
	origin            string
	generation        string
	aoProxy           string
	unknownGeneration bool
	invalidAOProxy    bool
}

// The sources of the committed AI Defense generation that /health reports.
const (
	aidGenerationSourceAVC     = "avc"
	aidGenerationSourceAPI     = "api"
	aidGenerationSourceDefault = "default"
)

// aidEndpointPollResult is the outcome of one endpoint config poll: "accepted"
// once the response is applied or matched the active config, "failed" when it
// could not be fetched or applied.
type aidEndpointPollResult struct {
	outcome string
	at      time.Time
}

func (m *ConfigManager) recordAIDEndpointPoll(outcome string) {
	m.aidEndpointLastPoll.Store(&aidEndpointPollResult{outcome: outcome, at: time.Now()})
}

// aidEndpointHealthState returns the committed generation source and the last
// endpoint config poll, or nil before the first poll.
func (m *ConfigManager) aidEndpointHealthState() (string, *aidEndpointPollResult) {
	source := aidGenerationSourceDefault
	if stored := m.aidGenerationSource.Load(); stored != nil {
		source = *stored
	}
	return source, m.aidEndpointLastPoll.Load()
}

// acceptedAIDEndpointPoll records an accepted response. It also returns
// ai.discovery to the v2 route after a refusal: an unchanged response does not
// reload, so the active adapter would otherwise keep v1 until the next change.
func (m *ConfigManager) acceptedAIDEndpointPoll() {
	m.recordAIDEndpointPoll("accepted")
	managedaid.ClearDiscoveryFallback()
}

type aidEndpointGenerationState struct {
	Origin     string `json:"origin"`
	Generation string `json:"generation"`
}

// restoreAIDEndpointGeneration runs before the startup reconciliation. The
// AVC overlay and polling switch still decide whether the saved value applies.
func (m *ConfigManager) restoreAIDEndpointGeneration(dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	dir := filepath.Join(dataDir, "aid-endpoint-config")
	m.aidEndpointGenerationPath = filepath.Join(dir, "tenant-generation.json")
	for _, check := range []func() error{
		func() error { return safefile.ValidatePrivateDirectory(dir) },
		func() error { return safefile.ValidatePrivateFile(m.aidEndpointGenerationPath) },
	} {
		if err := check(); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintln(os.Stderr, "[config] could not validate saved AI Defense tenant generation")
			}
			return
		}
	}
	raw, err := safefile.ReadRegularFileBounded(m.aidEndpointGenerationPath, 4096)
	var state aidEndpointGenerationState
	if err != nil || json.Unmarshal(raw, &state) != nil ||
		!validAIDEndpointConfigOrigin(config.CiscoAIDefenseEndpointOrigin(state.Origin)) ||
		(state.Generation != "" && state.Generation != config.AIDefenseGeneration2) {
		fmt.Fprintln(os.Stderr, "[config] could not read saved AI Defense tenant generation")
		return
	}
	m.aidEndpointGeneration = &state
	m.aidEndpointConfig.Store(&aidEndpointConfig{origin: state.Origin, generation: state.Generation})
}

// errAIDEndpointGenerationSave marks a response that was accepted at runtime
// but whose tenant generation could not be written.
var errAIDEndpointGenerationSave = errors.New("could not save AI Defense tenant generation")

// saveAIDEndpointGeneration is called with m.mu held after runtime acceptance.
// A failed write can be retried by the next poll without reloading the runtime.
func (m *ConfigManager) saveAIDEndpointGeneration(snapshot *aidEndpointConfig) error {
	if m.aidEndpointGenerationPath == "" || snapshot == nil || snapshot.unknownGeneration {
		return nil
	}
	state := aidEndpointGenerationState{Origin: snapshot.origin, Generation: snapshot.generation}
	if m.aidEndpointGeneration != nil && *m.aidEndpointGeneration == state {
		return nil
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("%w: %w", errAIDEndpointGenerationSave, err)
	}
	if err := safefile.WritePrivate(m.aidEndpointGenerationPath, raw); err != nil {
		return fmt.Errorf("%w: %w", errAIDEndpointGenerationSave, err)
	}
	m.aidEndpointGeneration = &state
	return nil
}

func (m *ConfigManager) invalidateAIDEndpointGeneration(next *config.Config) {
	remote := m.aidEndpointConfig.Load()
	if remote != nil && (remote.origin != next.CiscoAIDefense.Endpoint || next.CiscoAIDefense.ConfigPollInterval() <= 0) {
		m.aidEndpointConfig.Store(nil)
	}
	state := m.aidEndpointGeneration
	if state == nil || (state.Origin == next.CiscoAIDefense.Endpoint && next.CiscoAIDefense.ConfigPollInterval() > 0) {
		return
	}
	if err := os.Remove(m.aidEndpointGenerationPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "[config] could not clear saved AI Defense tenant generation")
		return
	}
	m.aidEndpointGeneration = nil
}

func validAIDEndpointConfigOrigin(origin string) bool {
	return config.ValidateAIDefenseEndpoint(origin) == nil && !strings.ContainsAny(origin, "?#%")
}

func fetchAIDEndpointConfig(ctx context.Context, client *http.Client, provider cloudreg.Provider, origin string) (aidEndpointConfig, error) {
	requestOrigin := config.CiscoAIDefenseEndpointOrigin(origin)
	if !validAIDEndpointConfigOrigin(requestOrigin) {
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
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(data, &wire); err != nil || wire == nil {
		return aidEndpointConfig{}, errors.New("invalid AI Defense config response")
	}
	result := aidEndpointConfig{origin: origin}
	var tenant string
	_ = json.Unmarshal(wire["tenant_type"], &tenant)
	switch tenant {
	case "AID_1_0":
	case "AID_2_0":
		result.generation = config.AIDefenseGeneration2
	default:
		result.unknownGeneration = true
	}
	if raw, supplied := wire["otlp_endpoint"]; supplied && tenant != "AID_1_0" {
		var endpoint *string
		if err := json.Unmarshal(raw, &endpoint); err != nil || endpoint == nil {
			result.invalidAOProxy = true
		} else if *endpoint != "" {
			proxy, err := url.Parse(*endpoint)
			var validated config.CiscoAIDefenseConfig
			if err == nil && strings.HasSuffix(strings.ToLower(proxy.Hostname()), ".cisco.com") {
				validated.SetAOProxyEndpoint(*endpoint)
			}
			result.aoProxy = validated.AOProxyEndpoint()
			result.invalidAOProxy = result.aoProxy == ""
		}
	}
	return result, nil
}

// applyAIDEndpointConfig reports whether the API response set the generation.
func (m *ConfigManager) applyAIDEndpointConfig(next *config.Config, env config.EnvConfig) bool {
	remote := m.aidEndpointConfig.Load()
	if remote == nil || !next.SecureClientIntegration() ||
		next.CiscoAIDefense.ConfigPollInterval() <= 0 || remote.origin != next.CiscoAIDefense.Endpoint {
		return false
	}
	generationFromAPI := !env.AIDefenseGenerationSet && !remote.unknownGeneration
	if generationFromAPI {
		next.CiscoAIDefense.SetAIDefenseGeneration(remote.generation)
	}
	if !env.AOProxyEndpointSet {
		next.CiscoAIDefense.SetAOProxyEndpoint(remote.aoProxy)
	}
	return generationFromAPI
}

func (s *Sidecar) runAIDEndpointConfigPoller(ctx context.Context) {
	m := s.configMgr
	client := &http.Client{Timeout: endpointConfigTimeout, CheckRedirect: refuseInspectRedirect}
	// Read the reconciled startup config after consuming any initial notification.
	select {
	case <-m.aidEndpointConfigWake:
	default:
	}
	current := m.Current()
	interval := current.CiscoAIDefense.ConfigPollInterval()
	if interval > 0 && current.SecureClientIntegration() && !m.EnvConfigRejected() {
		waitAIDEndpointPoll(ctx, m.aidEndpointConfigWake,
			time.Nanosecond+time.Duration(rand.Int64N(int64(min(5*time.Second, interval/10))+1)))
	}
	backoff := endpointConfigRetry
	for ctx.Err() == nil {
		current := m.Current()
		interval = current.CiscoAIDefense.ConfigPollInterval()
		delay := time.Duration(0)
		if current.SecureClientIntegration() && interval > 0 && !m.EnvConfigRejected() {
			delay = interval
			if s.pollAIDEndpointConfig(ctx, client, current.CiscoAIDefense.Endpoint) {
				backoff = endpointConfigRetry
			} else {
				delay = min(interval, backoff)
				backoff = min(interval, 2*delay)
			}
			delay -= time.Duration(rand.Int64N(int64(delay/10) + 1))
		}
		if waitAIDEndpointPoll(ctx, m.aidEndpointConfigWake, delay) {
			backoff = endpointConfigRetry
		}
	}
}

func waitAIDEndpointPoll(ctx context.Context, wake <-chan struct{}, delay time.Duration) bool {
	var due <-chan time.Time
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		due = timer.C
	}
	select {
	case <-ctx.Done():
	case <-due:
	case <-wake:
		return true
	}
	return false
}

func (s *Sidecar) pollAIDEndpointConfig(ctx context.Context, client *http.Client, origin string) bool {
	m := s.configMgr
	m.mu.Lock()
	epoch := m.aidEndpointConfigEpoch
	m.mu.Unlock()
	requestCtx, cancel := context.WithTimeout(ctx, endpointConfigTimeout)
	defer cancel()
	provider, err := s.ensureCMIDProvider(requestCtx)
	if err != nil {
		if ctx.Err() == nil {
			m.recordAIDEndpointPoll("failed")
		}
		return false
	}
	result, err := fetchAIDEndpointConfig(requestCtx, client, provider, origin)
	if err != nil {
		if ctx.Err() == nil {
			m.recordAIDEndpointPoll("failed")
			fmt.Fprintf(os.Stderr, "[config] AI Defense endpoint config poll failed: %v\n", err)
		}
		return false
	}
	if result.invalidAOProxy {
		fmt.Fprintln(os.Stderr, "[config] invalid otlp_endpoint in AI Defense endpoint config: API proxy discarded")
	}
	activated, err := m.acceptAIDEndpointConfig(ctx, result, epoch)
	if err != nil && ctx.Err() == nil {
		if errors.Is(err, errAIDEndpointGenerationSave) {
			// The response is active, so the poll stays accepted; returning
			// false retries the write.
			fmt.Fprintf(os.Stderr, "[config] AI Defense endpoint config applied; %v\n", err)
		} else {
			m.recordAIDEndpointPoll("failed")
			fmt.Fprintf(os.Stderr, "[config] could not apply AI Defense endpoint config: %v\n", err)
		}
	}
	if activated {
		// The provider observes device identity only after the 2.0 gate is active.
		_, _ = provider.Token(requestCtx)
	}
	return err == nil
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
	if previous != nil && previous.origin == result.origin {
		if result.unknownGeneration {
			result.generation = previous.generation
			result.unknownGeneration = previous.unknownGeneration
		}
		// Absence keeps the last good proxy. An explicitly invalid proxy
		// clears the API value without affecting the tenant generation.
		if result.aoProxy == "" && !result.invalidAOProxy {
			result.aoProxy = previous.aoProxy
		}
	}
	result.invalidAOProxy = false
	if previous != nil && *previous == result {
		m.acceptedAIDEndpointPoll()
		return false, m.saveAIDEndpointGeneration(previous)
	}
	m.aidEndpointConfig.Store(&result)
	if err := m.reloadLocked(ctx, endpointConfigReloadReason, false, nil); err != nil {
		m.aidEndpointConfig.Store(previous)
		return false, err
	}
	m.acceptedAIDEndpointPoll()
	activated := !current.AIDefense2() && m.Current().AIDefense2()
	return activated, m.saveAIDEndpointGeneration(m.aidEndpointConfig.Load())
}
