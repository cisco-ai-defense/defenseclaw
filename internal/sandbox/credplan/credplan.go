// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

// Package credplan is the credential plan every sandbox backend shares:
// which LLM credential the user consented to hand a sandbox, checked
// against the harness's provider profile and the floor's
// allowed_credentials, and the environment names no request may set. It
// plans only; how a credential reaches the sandbox (an OpenShell provider
// profile, a Strands Box route) is the backend's.
package credplan

import (
	"maps"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/triage"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// MaxCredentialValue bounds one credential value.
const MaxCredentialValue = 16 << 10

var envNamePattern = lazyregexp.New(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ValidEnvName reports a well-formed environment variable name.
func ValidEnvName(name string) bool { return envNamePattern.MatchString(name) }

// reservedEnv are variables a request may not set: DefenseClaw's own, the
// proxy settings DefenseClaw owns, and loader or shell startup hooks.
var reservedEnv = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "NODE_USE_ENV_PROXY", "NODE_OPTIONS",
	"PATH", "HOME", "SHELL", "BASH_ENV", "ENV", "PROMPT_COMMAND", "IFS",
}

// ReservedEnvName reports a variable a request may not set.
func ReservedEnvName(name string) bool {
	upper := strings.ToUpper(name)
	switch {
	case strings.HasPrefix(upper, "DEFENSECLAW_"), strings.HasPrefix(upper, "OPENSHELL_"),
		strings.HasPrefix(upper, "LD_"), strings.HasPrefix(upper, "DYLD_"):
		return true
	}
	return slices.Contains(reservedEnv, upper)
}

// ValidSecretValue reports a credential value that is set, bounded and on
// one line.
func ValidSecretValue(v string) bool {
	return v != "" && len(v) <= MaxCredentialValue && !strings.ContainsAny(v, "\x00\r\n")
}

// LLM is the harness LLM credential the user consented to share.
type LLM struct {
	// ProfileID is the provider profile the user chose (--llm).
	ProfileID string
	// Credentials are the profile's variables and their values.
	Credentials map[string]string
	// Harness is the harness's side of the profile: its hosts, env and
	// launch arguments.
	Harness harness.CredentialProfile
}

// Var is one credential variable a provider profile delivers.
type Var struct {
	Env      string
	Required bool
}

// PlanLLM validates the requested LLM credential against the harness's
// supported profiles. vars lists the variables the backend's form of the
// profile delivers (OpenShell renders its provider profile, pinned to the
// image's network binaries); its error is returned as it is. A nil req is
// no LLM credential.
func PlanLLM(spec *harness.Spec, req *sandboxapi.LLMCredential, vars func(id string) ([]Var, error)) (*LLM, error) {
	if req == nil {
		return nil, nil
	}
	id := strings.TrimSpace(req.Profile)
	cp, err := spec.CredentialProfile(id, req.BedrockRegion)
	if err != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%v", err)
	}
	list, err := vars(id)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	var required []string
	for _, v := range list {
		allowed[v.Env] = true
		if v.Required {
			required = append(required, v.Env)
		}
	}
	creds := map[string]string{}
	for k, v := range req.Credentials {
		if !allowed[k] {
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "provider profile %s has no credential %s", id, k)
		}
		if !ValidSecretValue(v) {
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential %s is empty or malformed", k)
		}
		creds[k] = v
	}
	for _, k := range required {
		if _, ok := creds[k]; !ok {
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "provider profile %s needs credential %s", id, k)
		}
	}
	return &LLM{ProfileID: id, Credentials: creds, Harness: cp}, nil
}

// Credential provider names (openshell.admin.allowed_credentials): the
// provider a --llm credential profile delivers a key for, and
// ProviderCustom for every --credential binding.
const (
	ProviderBedrock   = "bedrock"
	ProviderAnthropic = "anthropic"
	ProviderOpenAI    = "openai"
	ProviderCustom    = "credential"
)

// Provider is the provider name of a --llm credential profile: the
// Bedrock profiles of every harness are bedrock, the Anthropic and OpenAI
// API keys anthropic and openai, and the others their vendor
// (claude-oauth, github, amp, cursor, kiro, gemini).
func Provider(profileID string) string {
	id := strings.TrimPrefix(strings.TrimSpace(profileID), "defenseclaw-")
	switch {
	case id == "":
		return ""
	case strings.Contains(id, "bedrock"):
		return ProviderBedrock
	case id == "anthropic" || strings.HasSuffix(id, "-anthropic"):
		return ProviderAnthropic
	case id == "openai" || strings.HasSuffix(id, "-openai"):
		return ProviderOpenAI
	case strings.HasPrefix(id, "copilot-"):
		return strings.TrimPrefix(id, "copilot-")
	}
	return id
}

// Refusal is why the floor f refuses the credentials a sandbox receives
// (nil when it does not): the provider of the --llm credential profile
// llmProfile ("" for none), and any --credential binding (custom), must
// each be on openshell.admin.allowed_credentials when it is set; [none]
// allows no credentials at all.
func Refusal(f config.SandboxAdminConfig, llmProfile string, custom bool) *packs.Violation {
	if len(f.AllowedCredentials) == 0 {
		return nil
	}
	allowed := map[string]bool{}
	for _, name := range f.AllowedCredentials {
		allowed[strings.ToLower(strings.TrimSpace(name))] = true
	}
	refuse := func(what, provider string) *packs.Violation {
		kind := provider
		if provider == ProviderCustom {
			kind = "custom"
		}
		detail := what + " delivers " + sandboxapi.IndefiniteArticle(kind) + " " + kind + " credential, which your organization doesn't allow in sandboxes"
		if allowed[config.OpenShellCredentialsNone] {
			detail = what + " delivers a credential, and your organization allows none in sandboxes"
		} else {
			names := slices.Sorted(maps.Keys(allowed))
			detail += " (allowed: " + strings.Join(names, ", ") + ")"
		}
		return &packs.Violation{Key: "credentials", Source: packs.SourceFlag, Attempted: provider,
			Constraint: "openshell.admin.allowed_credentials", Fatal: true, Detail: detail}
	}
	if provider := Provider(llmProfile); provider != "" && (!allowed[provider] || allowed[config.OpenShellCredentialsNone]) {
		return refuse("the --llm credential", provider)
	}
	if custom && (!allowed[ProviderCustom] || allowed[config.OpenShellCredentialsNone]) {
		return refuse("a --credential binding", ProviderCustom)
	}
	return nil
}

// ModelEndpointRefusal is why the organization's egress lists refuse the
// endpoint of the --llm credential's provider (nil when they do not). The
// backend opens the endpoint to the harness directly, around the egress
// proxy, so openshell.admin.egress_block and egress_allow_only must cover
// it too; the user's own lists do not bind the model provider the user
// chose.
func ModelEndpointRefusal(eff *packs.Effective, host string) error {
	if triage.IsHostLocal(host) {
		return nil
	}
	if dec := eff.DecideEgress(host, 0); !dec.Allowed && (dec.Rule == packs.RuleAdminBlock || dec.Rule == packs.RuleAdminAllowOnly) {
		return AdminEndpointRefusal("llm", host, dec.Rule)
	}
	return nil
}

// AdminEndpointRefusal is the admin violation of a provider endpoint the
// organization's egress lists refuse.
func AdminEndpointRefusal(key, host string, rule packs.EgressRule) *packs.Violation {
	constraint, detail := "openshell.admin.egress_allow_only", host+" is not on your organization's list of allowed destinations"
	if rule == packs.RuleAdminBlock {
		constraint, detail = "openshell.admin.egress_block", host+" is on your organization's blocklist"
	}
	return &packs.Violation{Key: key, Source: packs.SourceFlag, Attempted: host, Constraint: constraint, Fatal: true, Detail: detail}
}
