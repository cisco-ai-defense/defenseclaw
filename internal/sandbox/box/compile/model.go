// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"fmt"
	"strconv"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

// ModelRoute contains only the public endpoint and the name of a secret in
// the trusted Box process environment. The value never enters box.toml or
// the sandbox's agent environment. Its fields are private so a caller cannot
// redirect a credential to an arbitrary host.
type ModelRoute struct {
	host    string
	envName string
}

func (r *ModelRoute) valid() bool {
	return r != nil && (r.host == "api.anthropic.com" && r.envName == "ANTHROPIC_API_KEY" ||
		r.host == "api.openai.com" && r.envName == "OPENAI_API_KEY")
}

func (r *ModelRoute) check(eff *packs.Effective) error {
	if !r.valid() {
		return ruleUnenforceable(eff, "llm.route")
	}
	return credplan.ModelEndpointRefusal(eff, r.host)
}

// ModelRouteForLLM accepts the two API-key profiles Box can bind. Other
// credential forms need a signing or refresh mechanism that Box v0.3.3 does
// not offer, and must be refused before any launch file is published.
func ModelRouteForLLM(eff *packs.Effective, llm *credplan.LLM) (*ModelRoute, error) {
	if llm == nil {
		return nil, nil
	}
	var route ModelRoute
	switch llm.ProfileID {
	case profiles.AnthropicID:
		route = ModelRoute{host: "api.anthropic.com", envName: "ANTHROPIC_API_KEY"}
	case profiles.OpenAIID:
		route = ModelRoute{host: "api.openai.com", envName: "OPENAI_API_KEY"}
	default:
		return nil, ruleUnenforceable(eff, "llm.profile")
	}
	if len(llm.Credentials) != 1 || !credplan.ValidSecretValue(llm.Credentials[route.envName]) {
		return nil, ruleUnenforceable(eff, "llm.credentials")
	}
	if err := route.check(eff); err != nil {
		return nil, err
	}
	return &route, nil
}

func (r *ModelRoute) policy() string {
	if r == nil {
		return ""
	}
	host := strconv.Quote(r.host)
	return fmt.Sprintf("@id(\"model_connect\")\npermit (principal, action == Box::Action::\"net:connect\", resource)\nwhen { context.input.host == %s && context.input.port == 443 };\n\n"+
		"@id(\"model_request\")\npermit (principal, action == Box::Action::\"http:request\", resource)\nwhen { context.input.host == %s && context.input.port == 443 };\n", host, host)
}
