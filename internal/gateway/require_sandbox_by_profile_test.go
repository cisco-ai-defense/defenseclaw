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
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestRequiredByProfile(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"a": {Sandbox: &config.OpenShellAdminConfig{RequiredFor: []string{"claudecode"}}},
		"b": {},
	}
	if got := requiredByProfile(cfg, "a", "claudecode"); got != "a" {
		t.Errorf("profile that requires = %q, want a", got)
	}
	if got := requiredByProfile(cfg, "a", "codex"); got != "" {
		t.Errorf("another connector = %q, want empty", got)
	}
	if got := requiredByProfile(cfg, "b", "claudecode"); got != "" {
		t.Errorf("profile without a rule = %q, want empty", got)
	}
	if got := requiredByProfile(cfg, "", "claudecode"); got != "" {
		t.Errorf("no profile = %q, want empty", got)
	}
}
