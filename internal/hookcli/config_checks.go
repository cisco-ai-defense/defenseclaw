// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/rulepackcheck"
	// The sandbox profile pack check (config.SandboxProfilePackCheck,
	// sandbox/packs init): a profile floor the gateway refuses is a
	// config load error here too, which closes the outage.
	_ "github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

func init() {
	// Register the lightweight, fail-closed custom rule pack validator
	// (rel-1-0-10:GAP-0603) so defenseclaw-hook validates custom pack
	// manifests, digests, YAML, regexes, and semantic CEL expressions without
	// linking internal/guardrail (cel-go, antlr4, protobuf, scanner). In full
	// binaries that link internal/guardrail, guardrail's primary registration
	// takes precedence.
	config.RegisterFallbackCustomRulePackValidator(rulepackcheck.ValidateCustomRulePack)
}
