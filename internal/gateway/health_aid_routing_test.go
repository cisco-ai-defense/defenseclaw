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

// A 1.0 Secure Client endpoint keeps the health body of main (issue #1092);
// a 2.0 endpoint reports its generation and where it came from.
func TestAIDefenseRoutingHealthOnlyOnAIDefense2(t *testing.T) {
	for name, generation := range map[string]string{"absent": "", "other": "3"} {
		cfg := &config.Config{DeploymentMode: "managed_enterprise"}
		cfg.CiscoAIDefense.SetAIDefenseGeneration(generation)
		if got := aiDefenseRoutingHealth(cfg); got != nil {
			t.Fatalf("%s generation: routing = %v, want none", name, got)
		}
	}
	if got := aiDefenseRoutingHealth(nil); got != nil {
		t.Fatalf("nil config: routing = %v", got)
	}
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.CiscoAIDefense.SetAIDefenseGeneration(config.AIDefenseGeneration2)
	got := aiDefenseRoutingHealth(cfg)
	if got["aid_generation"] != "2" || got["aid_generation_source"] != "avc" {
		t.Fatalf("2.0 routing = %v", got)
	}
}
