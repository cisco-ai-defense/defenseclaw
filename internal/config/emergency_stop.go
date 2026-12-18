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

package config

import (
	"fmt"
	"strings"
)

const (
	EmergencyStopLayerAuto = "auto"
	EmergencyStopLayerOff  = "off"
)

// EmergencyStopLayersConfig configures optional deeper enforcement layers for
// local Emergency Stop directives.
type EmergencyStopLayersConfig struct {
	Sandbox string `mapstructure:"sandbox" yaml:"sandbox,omitempty" json:"sandbox,omitempty"`
	Process string `mapstructure:"process" yaml:"process,omitempty" json:"process,omitempty"`
	Kernel  string `mapstructure:"kernel"  yaml:"kernel,omitempty"  json:"kernel,omitempty"`
	Egress  string `mapstructure:"egress"  yaml:"egress,omitempty"  json:"egress,omitempty"`
}

// EmergencyStopConfig holds the configuration switches for local Emergency Stop.
// Engaged directive state lives outside config.yaml in the host emergency-stop
// store so config reloads and policy bundles never clear an active stop.
type EmergencyStopConfig struct {
	// declared records that the source YAML explicitly contained an
	// emergency_stop block (for Secure Client rejection). Not serialized.
	declared bool

	Enabled     *bool                     `mapstructure:"enabled"      yaml:"enabled,omitempty"      json:"enabled,omitempty"`
	SignedInbox bool                      `mapstructure:"signed_inbox" yaml:"signed_inbox,omitempty" json:"signed_inbox,omitempty"`
	Layers      EmergencyStopLayersConfig `mapstructure:"layers"       yaml:"layers,omitempty"       json:"layers,omitempty"`
}

// DefaultEmergencyStopConfig returns the default Emergency Stop configuration.
func DefaultEmergencyStopConfig() EmergencyStopConfig {
	enabled := true
	return EmergencyStopConfig{
		Enabled:     &enabled,
		SignedInbox: false,
		Layers: EmergencyStopLayersConfig{
			Sandbox: EmergencyStopLayerAuto,
			Process: EmergencyStopLayerAuto,
			Kernel:  EmergencyStopLayerAuto,
			Egress:  EmergencyStopLayerOff,
		},
	}
}

// IsEnabled reports whether emergency-stop directives may be engaged.
// An omitted or nil Enabled defaults to true.
func (e EmergencyStopConfig) IsEnabled() bool {
	return e.Enabled == nil || *e.Enabled
}

// EffectiveSandboxLayer returns the resolved sandbox layer mode ("auto" or "off").
func (e EmergencyStopConfig) EffectiveSandboxLayer() string {
	return normalizeEmergencyStopLayer(e.Layers.Sandbox, EmergencyStopLayerAuto)
}

// EffectiveProcessLayer returns the resolved process containment layer mode ("auto" or "off").
func (e EmergencyStopConfig) EffectiveProcessLayer() string {
	return normalizeEmergencyStopLayer(e.Layers.Process, EmergencyStopLayerAuto)
}

// EffectiveKernelLayer returns the resolved kernel enforcement layer mode ("auto" or "off").
func (e EmergencyStopConfig) EffectiveKernelLayer() string {
	return normalizeEmergencyStopLayer(e.Layers.Kernel, EmergencyStopLayerAuto)
}

// EffectiveEgressLayer returns the resolved egress containment layer mode ("auto" or "off").
func (e EmergencyStopConfig) EffectiveEgressLayer() string {
	return normalizeEmergencyStopLayer(e.Layers.Egress, EmergencyStopLayerOff)
}

// IsDefault reports whether e matches DefaultEmergencyStopConfig semantically.
func (e EmergencyStopConfig) IsDefault() bool {
	return e.IsEnabled() &&
		!e.SignedInbox &&
		e.EffectiveSandboxLayer() == EmergencyStopLayerAuto &&
		e.EffectiveProcessLayer() == EmergencyStopLayerAuto &&
		e.EffectiveKernelLayer() == EmergencyStopLayerAuto &&
		e.EffectiveEgressLayer() == EmergencyStopLayerOff
}

func normalizeEmergencyStopLayer(raw, fallback string) string {
	v := strings.TrimSpace(strings.ToLower(raw))
	if v == "" {
		return fallback
	}
	return v
}

func validateEmergencyStopLayer(path, raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" || v == EmergencyStopLayerAuto || v == EmergencyStopLayerOff {
		return nil
	}
	return fmt.Errorf("%s must be %q or %q (got %q)", path, EmergencyStopLayerAuto, EmergencyStopLayerOff, raw)
}

// Validate checks emergency_stop field values.
func (e EmergencyStopConfig) Validate() error {
	for _, item := range []struct{ path, value string }{
		{"emergency_stop.layers.sandbox", e.Layers.Sandbox},
		{"emergency_stop.layers.process", e.Layers.Process},
		{"emergency_stop.layers.kernel", e.Layers.Kernel},
		{"emergency_stop.layers.egress", e.Layers.Egress},
	} {
		if err := validateEmergencyStopLayer(item.path, item.value); err != nil {
			return err
		}
	}
	return nil
}

// ValidateEmergencyStop validates emergency_stop and refuses it under Secure Client.
func (c *Config) ValidateEmergencyStop() error {
	if c == nil {
		return nil
	}
	if err := c.EmergencyStop.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.SecureClientIntegration() && (c.EmergencyStop.declared || !c.EmergencyStop.IsDefault()) {
		return fmt.Errorf("config: emergency_stop is not supported with the Secure Client integration")
	}
	return nil
}
