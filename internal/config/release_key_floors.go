// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

// releaseKeyFloors are the config.yaml keys added to the closed config
// schema after 1.0.9, each with the first release that reads it. An older
// device refuses the whole file when one is present, whatever its value, so
// the signer must not sign it for that device (GAP-4244). A key listed here
// covers everything under it. The list is the schemas/config difference
// between the release tags 1.0.9, 1.0.10, 1.0.11 and 1.0.12; add each new
// key with the release that first reads it. The keys with their own floor
// helpers (trusted connectors, account join, openclaw, routing, tokenomics,
// Hermes profiles) are listed again where they changed; a key named twice is
// reported once.
var releaseKeyFloors = []struct{ path, version string }{
	// 1.0.10
	{"application_protection.guardrail.cascade", "1.0.10"},
	{"connectors.openclaw", "1.0.10"},
	{"decision_model.block_risk_score", "1.0.10"},
	{"decision_model.escalate_rule_flagged", "1.0.10"},
	{"decision_model.flow_guard", "1.0.10"},
	{"decision_model.history_tool_results", "1.0.10"},
	{"decision_model.history_turns", "1.0.10"},
	{"decision_model.protocol", "1.0.10"},
	{"guardrail.cascade", "1.0.10"},
	{"guardrail.effects_rules_tier", "1.0.10"},
	{"guardrail.history_seen_max", "1.0.10"},
	{"guardrail.judge.intent_scope", "1.0.10"},
	{"guardrail.max_body_values", "1.0.10"},
	{"guardrail.profile_assignments.match.substrate", "1.0.10"},
	{"guardrail.secret_flow", "1.0.10"},
	{"observability.local.keep_rejected_records", "1.0.10"},
	{"observability.local.rejected_records_max_rows", "1.0.10"},
	{"observability.pricing", "1.0.10"},
	{"observability.tokenomics", "1.0.10"},
	{"openshell.admin.actor_secrets", "1.0.10"},
	{"openshell.admin.ask_hosts", "1.0.10"},
	{"openshell.admin.ask_timeout", "1.0.10"},
	{"openshell.admin.idle_suspend_after", "1.0.10"},
	{"openshell.admin.idle_suspend_tasks", "1.0.10"},
	{"openshell.admin.runtimes", "1.0.10"},
	{"openshell.admin.sandbox_class", "1.0.10"},
	{"openshell.admin.unattended_asks", "1.0.10"},
	{"openshell.admin.url_rules", "1.0.10"},
	{"substrate", "1.0.10"},
	// 1.0.11
	{"ai_discovery.include_skill_content_hashes", "1.0.11"},
	{"ai_discovery.include_skill_manifests", "1.0.11"},
	{"enterprise.openshell.allow_downgrade", "1.0.11"},
	{"guardrail.include_hook_event_content", "1.0.11"},
	{"notifications.substrate", "1.0.11"},
	{"openshell.admin.git_push", "1.0.11"},
	{"openshell.vault", "1.0.11"},
	{"routing.admin.budgets.warn_at_percent", "1.0.11"},
	{"routing.admin.rules.match.substrate", "1.0.11"},
	{"substrate.activity", "1.0.11"},
	{"substrate.admin.git_push", "1.0.11"},
	{"substrate.bundles.oci", "1.0.11"},
	{"substrate.egress.no_swap_hosts", "1.0.11"},
	{"substrate.extproc.rate_limits", "1.0.11"},
	{"substrate.files", "1.0.11"},
	{"substrate.git", "1.0.11"},
	{"substrate.identity.kube_sign_in", "1.0.11"},
	{"substrate.identity.revocation", "1.0.11"},
	{"substrate.interactive", "1.0.11"},
	{"substrate.launcher", "1.0.11"},
	{"substrate.relay_cert_reissue", "1.0.11"},
	{"substrate.relay_tls", "1.0.11"},
	{"substrate.secret_templates", "1.0.11"},
	{"substrate.secrets.inject.allow_echo", "1.0.11"},
	{"substrate.self_service_secrets", "1.0.11"},
	{"substrate.skills", "1.0.11"},
	{"substrate.usage", "1.0.11"},
	// 1.0.12
	{"connectors.hermes", "1.0.12"},
	{"enterprise.kernel", "1.0.12"},
	{"enterprise.sandbox", "1.0.12"},
	{"observability.pricing.models.long_context", "1.0.12"},
	{"sandbox", "1.0.12"},
	// 1.0.13
	{"ai_discovery.runtime.enable_file_drop_detection", "1.0.13"},
	{"ai_discovery.runtime.file_drop_roots", "1.0.13"},
	{"enterprise.owner_selection", "1.0.13"},
	{"guardrail.detection_strategy_tool_result", "1.0.13"},
	{"guardrail.profile_selection", "1.0.13"},
	{"guardrail.semantic_tool_result_threshold", "1.0.13"},
	// 1.0.14
	{"emergency_stop", "1.0.14"},
	// 1.0.15
	{"application_protection.connectors.*.guardrail.rules.steering", "1.0.15"},
	{"application_protection.connectors.*.guardrail.rules.steering_enabled", "1.0.15"},
	{"application_protection.guardrail.rules.steering", "1.0.15"},
	{"application_protection.guardrail.rules.steering_enabled", "1.0.15"},
	{"guardrail.connectors.*.rules.steering", "1.0.15"},
	{"guardrail.connectors.*.rules.steering_enabled", "1.0.15"},
	{"guardrail.profiles.*.connectors.*.rules.steering", "1.0.15"},
	{"guardrail.profiles.*.connectors.*.rules.steering_enabled", "1.0.15"},
	{"guardrail.profiles.*.rules.steering", "1.0.15"},
	{"guardrail.profiles.*.rules.steering_enabled", "1.0.15"},
	{"guardrail.rules.steering", "1.0.15"},
	{"guardrail.rules.steering_enabled", "1.0.15"},
}

// releaseValueFloors are values added to an existing key's closed list
// after 1.0.9: the key itself is older, the value is refused by an older
// device's schema (GAP-4244: openshell.admin.runtimes [box] signed for
// 1.0.11).
var releaseValueFloors = []struct{ path, value, version string }{
	{"guardrail.cascade.lanes.effects", "on", "1.0.11"},
	{"routing.admin.budgets.scope", "actor", "1.0.11"},
	{"routing.admin.budgets.scope", "batch", "1.0.11"},
	{"config_version", "10", "1.0.12"},
	{"openshell.admin.runtimes", "box", "1.0.12"},
	{"substrate.admin.runtimes", "box", "1.0.12"},
	{"ai_discovery.runtime.planes", "d", "1.0.13"},
}

// ReleaseKeyFloorsInRaw lists the keys and values of releaseKeyFloors and
// releaseValueFloors that a config.yaml sets, and the earliest release that
// reads all of them ("" when it sets none). It reads the raw YAML, so a key
// counts even when its value is false or empty; a list on the way to a key
// is searched in every item.
func ReleaseKeyFloorsInRaw(raw []byte) (keys []string, floor string) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, ""
	}
	seen := map[string]bool{}
	raise := func(name, version string) {
		if !seen[name] {
			seen[name] = true
			keys = append(keys, name)
		}
		if floor == "" || semver.Compare("v"+version, "v"+floor) > 0 {
			floor = version
		}
	}
	for _, key := range releaseKeyFloors {
		if len(rawValuesAt(doc, strings.Split(key.path, "."))) > 0 {
			raise(key.path, key.version)
		}
	}
	for _, value := range releaseValueFloors {
		for _, got := range rawValuesAt(doc, strings.Split(value.path, ".")) {
			if rawValueHas(got, value.value) {
				raise(value.path+": "+value.value, value.version)
				break
			}
		}
	}
	sort.Strings(keys)
	return keys, floor
}

// rawValuesAt is every value at path in node, through maps and lists; a "*"
// segment is every value of a map of named entries (a connector, a profile).
func rawValuesAt(node any, path []string) []any {
	if len(path) == 0 {
		return []any{node}
	}
	switch n := node.(type) {
	case map[string]any:
		if path[0] == "*" {
			var out []any
			for _, child := range n {
				out = append(out, rawValuesAt(child, path[1:])...)
			}
			return out
		}
		child, ok := n[path[0]]
		if !ok {
			return nil
		}
		return rawValuesAt(child, path[1:])
	case []any:
		var out []any
		for _, item := range n {
			out = append(out, rawValuesAt(item, path)...)
		}
		return out
	}
	return nil
}

// rawValueHas reports a scalar equal to want, or a list holding one.
func rawValueHas(value any, want string) bool {
	if list, ok := value.([]any); ok {
		for _, item := range list {
			if rawValueHas(item, want) {
				return true
			}
		}
		return false
	}
	if value == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(fmt.Sprint(value)), want)
}
