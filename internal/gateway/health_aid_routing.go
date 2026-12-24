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
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
)

// aiDefenseRoutingHealth is the "ai_defense_routing" object of /health on an
// AI Defense 2.0 Secure Client endpoint: the tenant generation, where it came
// from, and the route ai.discovery batches take. A 1.0 endpoint keeps the
// health body of main (issue #1092), so it is nil there.
func aiDefenseRoutingHealth(cfg *config.Config) map[string]interface{} {
	if !cfg.AIDefense2() {
		return nil
	}
	// TODO(#1580): report "api" when the endpoint config poller set the
	// generation, and add the last poll outcome and its age; rebase before
	// merge. On main only env_config.json (avc) sets a 2.0 generation.
	body := map[string]interface{}{
		"aid_generation":        config.AIDefenseGeneration2,
		"aid_generation_source": "avc",
	}
	if route, ok := managedaid.CurrentDiscoveryIngestRoute(); ok {
		body["discovery_ingest_path"] = route.Path
		body["discovery_ingest_fallback"] = route.Fallback
	}
	return body
}
