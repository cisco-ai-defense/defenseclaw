// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "encoding/json"

const maxAgentInspectSSPBytes = 32 * 1024

// Keep the shared AO JSON shape while dropping fields outside the SSP contract.
// Only the inspection client creates this in-process evidence.
type agentSSPResult struct {
	Type         string          `json:"agent_control.profile_type"`
	Composite    bool            `json:"agent_control.is_composite"`
	ProfileIDs   []string        `json:"agent_control.profile_ids"`
	ProfileNames []string        `json:"agent_control.profile_names"`
	Action       string          `json:"agent_control.profile.action"`
	Rules        *[]agentSSPRule `json:"agent_control.ssp_details.rules,omitempty"`
	Techniques   *[]string       `json:"agent_control.ssp_details.attack_techniques,omitempty"`
	Severity     string          `json:"agent_control.ssp_details.severity,omitempty"`
	IsSafe       *bool           `json:"agent_control.ssp_details.is_safe,omitempty"`
}

type agentSSPRule struct {
	Classification string   `json:"classification"`
	Name           string   `json:"name"`
	Entities       []string `json:"detected_entities"`
	Standards      []string `json:"standards"`
}

func agentInspectSSPResults(value any) string {
	items, ok := value.([]any)
	if !ok || len(items) == 0 || len(items) > 256 {
		return ""
	}
	raw, err := json.Marshal(items)
	if err != nil || len(raw) > maxAgentInspectSSPBytes {
		return ""
	}
	var results []agentSSPResult
	if err := json.Unmarshal(raw, &results); err != nil {
		return ""
	}
	for _, result := range results {
		if result.Type != "SSP_PROFILE" || len(result.ProfileIDs) == 0 {
			return ""
		}
		switch result.Action {
		case "BLOCK", "ALLOW", "SKIPPED":
		default:
			return ""
		}
	}
	safe, err := json.Marshal(results)
	if err != nil || len(safe) > maxAgentInspectSSPBytes {
		return ""
	}
	return string(safe)
}
