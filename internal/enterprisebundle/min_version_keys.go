// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle

import (
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// CheckKeyProductFloor refuses to sign a config that sets a key only
// 1.0.6 and later read (enterprise.identity.trusted_connectors,
// connectors.agent_gateway, guardrail.chains.root_scope) unless the bundle
// carries min_product_version 1.0.6 or later. The same holds for the later
// keys: enterprise.account_join (1.0.7), the routing keys and
// observability.tokenomics / observability.pricing (1.0.10), including the
// long-context pricing tier (1.0.12). An older device refuses the unknown
// key. The floor also covers profile selection, profile priority,
// machine_overlay and enterprise.owner_selection (1.0.12). Refusal is
// product_too_old, and keeps a rollback to an older build from loading a
// policy it cannot read.
func CheckKeyProductFloor(cfg *config.Config, rawConfig []byte, minProductVersion string) error {
	keys := cfg.UsesMinProductVersion106Keys()
	floor := config.TrustedConnectorsMinProductVersion
	if later := cfg.UsesMinProductVersion107Keys(); len(later) > 0 {
		// enterprise.account_join: 1.0.7 and later.
		keys, floor = append(keys, later...), config.AccountJoinMinProductVersion
	}
	if later := cfg.UsesMinProductVersion110Keys(); len(later) > 0 {
		// connectors.openclaw: 1.0.10 and later.
		keys, floor = append(keys, later...), config.OpenClawConnectorMinProductVersion
	}
	if later := config.RoutingMinVersionKeysInRaw(rawConfig); len(later) > 0 {
		// semantic routing policy, route-only and profile routing: 1.0.10 and later.
		keys, floor = append(keys, later...), config.RoutingMinProductVersion
	}
	if later, tokenomicsFloor := config.TokenomicsMinVersionKeysInRaw(rawConfig); len(later) > 0 {
		keys = append(keys, later...)
		if semver.Compare("v"+tokenomicsFloor, "v"+floor) > 0 {
			floor = tokenomicsFloor
		}
	}
	if later := cfg.UsesMinProductVersion112Keys(); len(later) > 0 {
		// connectors.hermes (Hermes named profiles): 1.0.12 and later.
		keys = append(keys, later...)
		if semver.Compare("v"+config.HermesConnectorMinProductVersion, "v"+floor) > 0 {
			floor = config.HermesConnectorMinProductVersion
		}
	}
	if later, releaseFloor := config.ReleaseKeyFloorsInRaw(rawConfig); len(later) > 0 {
		// Every key and value added to the closed schema after 1.0.9
		// (GAP-4244: the Box runtime value, enterprise.kernel, the
		// substrate keys, the vault and skill-inventory keys).
		for _, key := range later {
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
		if floor == "" || semver.Compare("v"+releaseFloor, "v"+floor) > 0 {
			floor = releaseFloor
		}
	}
	if later := config.ProfileSelectionMinVersionKeysInRaw(rawConfig); len(later) > 0 {
		for _, key := range later {
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
		if floor == "" || semver.Compare("v"+config.ProfileSelectionMinProductVersion, "v"+floor) > 0 {
			floor = config.ProfileSelectionMinProductVersion
		}
	}
	if len(keys) == 0 {
		return nil
	}
	min := strings.TrimSpace(minProductVersion)
	if min == "" || !IsReleaseVersion(min) || semver.Compare("v"+min, "v"+floor) < 0 {
		return refuse(CodeConfigInvalid, "min_product_version",
			"config.yaml sets %s, which DefenseClaw %s and later read; sign with --min-product-version %s or later",
			strings.Join(keys, ", "), floor, floor)
	}
	return nil
}
