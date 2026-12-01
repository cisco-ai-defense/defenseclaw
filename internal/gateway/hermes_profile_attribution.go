// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Hermes named profiles (Preview, GitHub #1472). From Hermes 2026.9.14 on,
// every shell-hook payload carries a top-level "profile": the profile Hermes
// derived from the home it runs in ("default", the profile id, or "custom"
// for a home outside profiles/). A tool argument named profile lands under
// "extra", never at the top level, so the model cannot set it. The gateway
// records it on every Hermes hook audit row and, when the configuration
// selects named profiles, decides the event with that profile's mode.

// Audit extra keys of a Hermes hook row.
const (
	hermesProfileExtra       = "hermes_profile"
	hermesProfileStatusExtra = "hermes_profile_status"
)

// Hermes profile attribution statuses.
const (
	hermesProfileDefault      = "default"      // the default profile
	hermesProfileSelected     = "selected"     // a named profile connectors.hermes.profiles selects
	hermesProfileUnselected   = "unselected"   // a named profile that is not selected
	hermesProfileAmbiguous    = "ambiguous"    // custom, malformed or not a Hermes id
	hermesProfileUnattributed = "unattributed" // no profile field while profiles are selected
)

// hermesProfileAttribution reads the profile of a Hermes hook payload
// against the selected profiles. It returns ("", "") when nothing is to be
// recorded: no selection and no profile field or the default profile (a
// default-only install keeps its 1.0.11 records). With no selection a named
// profile is still recorded (unselected), with no policy change.
func hermesProfileAttribution(payload map[string]interface{}, selected []string) (label, status string) {
	raw, present := payload["profile"]
	if !present || raw == nil {
		if len(selected) == 0 {
			return "", ""
		}
		return "unknown", hermesProfileUnattributed
	}
	value, ok := raw.(string)
	if !ok || len(value) > 64 {
		return "invalid", hermesProfileAmbiguous
	}
	switch {
	case value == "default" && len(selected) == 0:
		// A default-only install keeps its 1.0.11 records and session keys.
		return "", ""
	case value == "default":
		return value, hermesProfileDefault
	case value == "custom":
		return value, hermesProfileAmbiguous
	case !config.HermesProfileID(value):
		return "invalid", hermesProfileAmbiguous
	}
	for _, name := range selected {
		if name == value {
			return value, hermesProfileSelected
		}
	}
	return value, hermesProfileUnselected
}

// hermesProfileRequest is the Hermes profile of one hook request and the
// mode its decisions read.
type hermesProfileRequest struct {
	label, status string
	// mode overlays the hermes connector mode ("" keeps the configured
	// resolution): a selected profile's own mode, or the strictest mode for
	// an event whose profile is not selected or cannot be told.
	mode string

	mu      sync.Mutex
	base    *config.Config
	derived *config.Config
}

type hermesProfileContextKey struct{}

// withHermesProfile keeps the Hermes profile of req for its decisions and
// audit. cfg is the request's decision configuration (identity profile
// applied).
func withHermesProfile(ctx context.Context, cfg *config.Config, req *agentHookRequest) context.Context {
	if req == nil || req.HermesProfileStatus == "" || !strings.EqualFold(req.ConnectorName, "hermes") {
		return ctx
	}
	hp := &hermesProfileRequest{label: req.HermesProfile, status: req.HermesProfileStatus}
	if cfg != nil && !cfg.SecureClientIntegration() && len(cfg.HermesProfileNames()) > 0 {
		switch req.HermesProfileStatus {
		case hermesProfileSelected:
			hp.mode, _ = cfg.HermesProfileMode(req.HermesProfile)
		case hermesProfileUnselected, hermesProfileAmbiguous, hermesProfileUnattributed:
			if strictest := cfg.HermesStrictestMode(); !strings.EqualFold(strictest, cfg.EffectiveGuardrailModeForConnector("hermes")) {
				hp.mode = strictest
			}
		}
	}
	return context.WithValue(ctx, hermesProfileContextKey{}, hp)
}

func hermesProfileFromContext(ctx context.Context) *hermesProfileRequest {
	if ctx == nil {
		return nil
	}
	hp, _ := ctx.Value(hermesProfileContextKey{}).(*hermesProfileRequest)
	return hp
}

// hermesProfileDecisionConfig is cfg with the request's Hermes profile mode,
// one copy per request and base configuration.
func hermesProfileDecisionConfig(ctx context.Context, cfg *config.Config) *config.Config {
	hp := hermesProfileFromContext(ctx)
	if hp == nil || hp.mode == "" || cfg == nil || cfg.SecureClientIntegration() {
		return cfg
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()
	if hp.base != cfg {
		hp.base, hp.derived = cfg, cfg.WithHermesProfileMode(hp.mode)
	}
	return hp.derived
}

// hermesProfileAuditExtra names the Hermes profile of a hook row; nil for
// another connector or a default-only install without a profile field.
func hermesProfileAuditExtra(ctx context.Context) map[string]string {
	hp := hermesProfileFromContext(ctx)
	if hp == nil {
		return nil
	}
	return map[string]string{hermesProfileExtra: hp.label, hermesProfileStatusExtra: hp.status}
}

// hermesProfileSessionScope is the profile part of a Hermes task-session
// key, so two profiles behind one multiplexed gateway (one agent identity)
// never share a session.
func hermesProfileSessionScope(req *agentHookRequest) string {
	if req == nil {
		return ""
	}
	return req.HermesProfile
}

// hermesGuardedProfiles is the committed configuration's Hermes profile
// selection, for the agent hook config guard, which has no configuration of
// its own (applyHermesProfilePosture sets it at start and on every commit).
var hermesGuardedProfiles atomic.Pointer[[]string]

func applyHermesProfilePosture(cfg *config.Config) {
	if cfg == nil {
		return
	}
	names := cfg.HermesProfileNames()
	hermesGuardedProfiles.Store(&names)
}

// hermesGuardedProfileConfigs are the config.yaml files of the selected
// Hermes named profiles under the root config rootConfig.
func hermesGuardedProfileConfigs(rootConfig string) []string {
	names := hermesGuardedProfiles.Load()
	if names == nil || len(*names) == 0 || rootConfig == "" {
		return nil
	}
	out := make([]string, 0, len(*names))
	for _, name := range *names {
		out = append(out, filepath.Join(filepath.Dir(rootConfig), "profiles", name, "config.yaml"))
	}
	return out
}
