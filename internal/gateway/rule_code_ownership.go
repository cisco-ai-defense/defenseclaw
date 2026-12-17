// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "sort"

// RuleCodeOwnership is what the gateway's code registries say about one rule
// ID, without the Go checks themselves. The rules catalog generator
// (cmd/generate-config-catalogs) derives each rule's can-block class from it,
// so the class follows the registries instead of a hand-kept copy.
type RuleCodeOwnership struct {
	// Semantic is set when semanticOwners has an entry for the rule, or when
	// the rule is an alias another owner's finding claims (AliasOf).
	Semantic bool
	// AliasOf is the semantic owner whose finding also claims this rule ID
	// (equivalent, matched-only and unmatched claims); the alias carries
	// the owner's ceilings.
	AliasOf string
	// SemanticDetectionOnly, SemanticAlertOnly and SemanticStrictEnforced
	// are the owner's ceilings (dispatchTrustedActionWith): record only,
	// alert at most, or alert outside the strict tier.
	SemanticDetectionOnly  bool
	SemanticAlertOnly      bool
	SemanticStrictEnforced bool
	// SemanticStrictBlocksProven allows a proven alert-only finding to block
	// in the strict tier.
	SemanticStrictBlocksProven bool
	// Exact is set when exactFallbackContracts has an entry for the rule: a
	// pattern rule that blocks only when its contract proves the call.
	Exact bool
	// ExactDetectionOnly and ExactAlertOnly are that contract's ceilings
	// (filterExactFallbackFindings).
	ExactDetectionOnly bool
	ExactAlertOnly     bool
	// ExactStrictBlocksProven allows a proven exact fallback to block in strict.
	ExactStrictBlocksProven bool
	// SensitivePath is set when a typed sensitive-path matcher
	// (trustedActionSensitivePathRuleMatchers) proves the rule's target.
	SensitivePath bool
	// CodeAlertOnly is the ceiling of a Go-only reader that never blocks.
	CodeAlertOnly bool
}

// RuleCodeOwnershipFor reports the code registry entries of ruleID.
func RuleCodeOwnershipFor(ruleID string) RuleCodeOwnership {
	var out RuleCodeOwnership
	owner, ok := semanticOwnerMetadata[ruleID]
	if !ok {
		if alias, found := semanticAliasOwner(ruleID); found {
			owner, ok = semanticOwnerMetadata[alias], true
			out.AliasOf = alias
		}
	}
	if ok {
		out.Semantic = true
		out.SemanticDetectionOnly = owner.detectionOnly
		out.SemanticAlertOnly = owner.alertOnly
		out.SemanticStrictEnforced = owner.strictEnforced
		out.SemanticStrictBlocksProven = owner.strictBlocksProven
	}
	if contract, ok := exactFallbackMetadata[ruleID]; ok {
		out.Exact = true
		out.ExactDetectionOnly = contract.detectionOnly
		out.ExactAlertOnly = contract.alertOnly
		out.ExactStrictBlocksProven = contract.strictBlocksProven
	}
	out.SensitivePath = sensitivePathRuleIDs[ruleID]
	out.CodeAlertOnly = ruleID == pageScriptSessionEgressRuleID
	return out
}

// semanticAliasOwner is the first owner, by rule ID, whose finding claims
// ruleID.
func semanticAliasOwner(ruleID string) (string, bool) {
	ids := make([]string, 0, len(semanticOwnerMetadata))
	for id := range semanticOwnerMetadata {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		owner := semanticOwnerMetadata[id]
		for _, claims := range [][]string{owner.equivalentAliases, owner.matchedOnlyAliases, owner.unmatchedClaims} {
			for _, claimed := range claims {
				if claimed == ruleID {
					return id, true
				}
			}
		}
	}
	return "", false
}

// RuleActionCategory reports whether category holds rules about what a tool
// call does, which only the trusted tool-call dispatcher evaluates (content
// scans leave them out).
func RuleActionCategory(category string) bool {
	return ruleActionCategory(category)
}
