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
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
)

// aiDefenseRoutingHealth is the "ai_defense_routing" object of /health on an
// AI Defense 2.0 Secure Client endpoint: the tenant generation, where it came
// from (avc, api or default), the last endpoint config poll, and the route
// ai.discovery batches take. A 1.0 endpoint keeps the health body of main
// (issue #1092), so it is nil there.
func aiDefenseRoutingHealth(
	cfg *config.Config,
	state func() (string, *aidEndpointPollResult),
	now time.Time,
) map[string]interface{} {
	if !cfg.AIDefense2() {
		return nil
	}
	source, poll := aidGenerationSourceDefault, (*aidEndpointPollResult)(nil)
	if state != nil {
		source, poll = state()
	}
	body := map[string]interface{}{
		"aid_generation":        config.AIDefenseGeneration2,
		"aid_generation_source": source,
	}
	if poll != nil {
		body["last_config_poll"] = map[string]interface{}{
			"outcome":     poll.outcome,
			"age_seconds": int64(max(now.Sub(poll.at), 0) / time.Second),
		}
	}
	if route, ok := managedaid.CurrentDiscoveryIngestRoute(); ok {
		body["discovery_ingest_path"] = route.Path
		body["discovery_ingest_fallback"] = route.Fallback
	}
	return body
}
