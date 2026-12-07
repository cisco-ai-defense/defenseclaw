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

package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/wrapper"
)

// ResolveHarness accepts a connector name (claudecode, claude-code), the
// command a user types (claude, codex) or the display name.
func ResolveHarness(name string) (*harness.Spec, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return nil, fmt.Errorf("name a harness: %s", harnessList())
	}
	if spec, ok := harness.Get(config.NormalizeConnectorName(n)); ok {
		return spec, nil
	}
	for _, h := range harness.Names() {
		spec, _ := harness.Get(h)
		if spec.Command == n || strings.EqualFold(spec.DisplayName, name) || strings.ReplaceAll(strings.ToLower(spec.DisplayName), " ", "") == n {
			return spec, nil
		}
	}
	return nil, fmt.Errorf("unknown harness %q (supported: %s)", name, harnessList())
}

func harnessList() string {
	var parts []string
	for _, h := range harness.Names() {
		spec, _ := harness.Get(h)
		parts = append(parts, HarnessArg(spec)+" ("+spec.DisplayName+")")
	}
	return strings.Join(parts, ", ")
}

// LLM credential selections for --llm and sandbox.llm.
const (
	LLMAuto        = config.OpenShellLLMAuto
	LLMNone        = config.OpenShellLLMNone
	LLMAnthropic   = config.OpenShellLLMAnthropic
	LLMClaudeOAuth = config.OpenShellLLMClaudeOAuth
	LLMOpenAI      = config.OpenShellLLMOpenAI
	LLMBedrock     = config.OpenShellLLMBedrock
	LLMGemini      = config.OpenShellLLMGemini
)

// Where a run's model credential choice comes from, for its messages.
const (
	llmFromFlag   = "--llm"
	llmFromConfig = config.SandboxKey + ".llm"
)

// runLLM is the model credential choice of a run: --llm, else
// sandbox.llm, else auto; where it came from; and, when a configured
// provider is one the harness has no credential for (sandbox.llm is one
// key for every harness), the note that the run takes auto instead. A
// harness that shares no model credential at all (it logs in inside) takes
// auto without the note, which every one of its runs would repeat. The flag
// names this harness's own choice, so an unknown one there is an error
// (detectLLM).
func (a *App) runLLM(spec *harness.Spec, flag string) (choice, from, note string) {
	if c := strings.ToLower(strings.TrimSpace(flag)); c != "" {
		return c, llmFromFlag, ""
	}
	c := ""
	if a.Cfg != nil {
		c = strings.ToLower(strings.TrimSpace(a.Cfg.Sandbox.LLM))
	}
	if c == "" || c == LLMAuto {
		return LLMAuto, llmFromFlag, ""
	}
	if cands := a.llmCandidates(spec); c != LLMNone && !slices.ContainsFunc(cands, func(cand llmCandidate) bool { return cand.llm == c }) {
		if len(cands) == 0 {
			return LLMAuto, llmFromFlag, ""
		}
		return LLMAuto, llmFromFlag, llmFromConfig + " is " + c + ", which " + spec.DisplayName +
			" cannot use, so this run shares the credential --llm auto finds"
	}
	return c, llmFromConfig, ""
}

// EnvBedrockToken holds a short-term Amazon Bedrock API key.
const EnvBedrockToken = "AWS_BEARER_TOKEN_BEDROCK"

// llmChoice is the model credential a run shares with the sandbox.
type llmChoice struct {
	Credential *sandboxapi.LLMCredential
	// Source names where the secret came from (an env var or a file), for
	// the banner; the value is never printed.
	Source string
	// Hosts the placeholder resolves at.
	Hosts []string
	// Note explains a run without a credential.
	Note string
	// Configured is the sandbox.llm choice the run took, when it came
	// from there rather than --llm (the run's record keeps it, so a resume
	// with the same --llm is not told it is ignored).
	Configured string
}

// llmCandidate is one model credential a harness can share: the --llm
// choice, the provider profile, the variable the sandbox reads, where the
// value comes from on this machine (for the banner), and the value.
type llmCandidate struct {
	llm, profile, envName, source string
	value                         func() string
}

// llmCandidates are the harness's model credentials in the order --llm
// auto tries them.
func (a *App) llmCandidates(spec *harness.Spec) []llmCandidate {
	fromEnv := func(names ...string) func() string {
		return func() string {
			for _, n := range names {
				if v := strings.TrimSpace(a.Getenv(n)); v != "" {
					return v
				}
			}
			return ""
		}
	}
	switch spec.Name {
	case "claudecode":
		return []llmCandidate{
			{LLMAnthropic, profiles.AnthropicID, "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY", fromEnv("ANTHROPIC_API_KEY")},
			{LLMClaudeOAuth, profiles.ClaudeOAuthID, "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", fromEnv("CLAUDE_CODE_OAUTH_TOKEN")},
			{LLMBedrock, profiles.ClaudeBedrockMantleID, "ANTHROPIC_API_KEY", EnvBedrockToken, fromEnv(EnvBedrockToken)},
		}
	case "codex":
		return []llmCandidate{
			{LLMOpenAI, profiles.OpenAIID, "OPENAI_API_KEY", "OPENAI_API_KEY", fromEnv("OPENAI_API_KEY", "CODEX_API_KEY")},
			{LLMOpenAI, profiles.OpenAIID, "OPENAI_API_KEY", "~/.codex/auth.json", a.codexAuthKey},
			{LLMBedrock, profiles.CodexBedrockMantleID, "BEDROCK_MANTLE_API_KEY", EnvBedrockToken, fromEnv(EnvBedrockToken)},
		}
	case "opencode":
		return []llmCandidate{
			{LLMAnthropic, profiles.OpenCodeAnthropicID, "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY", fromEnv("ANTHROPIC_API_KEY")},
			{LLMOpenAI, profiles.OpenCodeOpenAIID, "OPENAI_API_KEY", "OPENAI_API_KEY", fromEnv("OPENAI_API_KEY")},
			{LLMBedrock, profiles.OpenCodeBedrockMantleID, "BEDROCK_MANTLE_API_KEY", EnvBedrockToken, fromEnv(EnvBedrockToken)},
		}
	case "copilot":
		// Bring-your-own-provider mode: the key goes to Copilot as
		// COPILOT_PROVIDER_API_KEY. The GitHub-token profile (Copilot's own
		// models) has no --llm choice; its endpoint set is unverified.
		return []llmCandidate{
			{LLMAnthropic, profiles.CopilotAnthropicID, "COPILOT_PROVIDER_API_KEY", "ANTHROPIC_API_KEY", fromEnv("ANTHROPIC_API_KEY")},
			{LLMBedrock, profiles.CopilotBedrockMantleID, "COPILOT_PROVIDER_API_KEY", EnvBedrockToken, fromEnv(EnvBedrockToken)},
		}
	case "hermes":
		return []llmCandidate{
			{LLMOpenAI, profiles.OpenAIID, "OPENAI_API_KEY", "OPENAI_API_KEY", fromEnv("OPENAI_API_KEY")},
			{LLMAnthropic, profiles.AnthropicID, "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY", fromEnv("ANTHROPIC_API_KEY")},
			{LLMBedrock, profiles.BedrockMantleOpenAIID, "BEDROCK_MANTLE_API_KEY", EnvBedrockToken, fromEnv(EnvBedrockToken)},
		}
	case "antigravity":
		// An API key skips the Google sign-in; without one, sign in inside
		// the sandbox.
		return []llmCandidate{
			{LLMGemini, profiles.GeminiID, "GEMINI_API_KEY", "GEMINI_API_KEY", fromEnv("GEMINI_API_KEY")},
		}
	}
	return nil
}

// modelKeyVariables are variables besides the provider profiles' own that
// a harness reads its model key from: a --credential binding of one is the
// run's model credential. Hermes's managed provider reads its key from
// HERMES_DEFENSECLAW_API_KEY, for the OpenAI-compatible endpoint in
// HERMES_DEFENSECLAW_BASE_URL.
var modelKeyVariables = map[string][]string{
	"hermes": {connector.HermesSandboxProviderKeyEnv},
}

// detectLLM picks the harness's model credential from the user's
// environment (and, for Codex, ~/.codex/auth.json): auto takes the first of
// llmCandidates that is set, an Amazon Bedrock key last. reserved are
// variable names --credential already binds; they win. from names where the
// choice came from (--llm or sandbox.llm), for the messages.
func (a *App) detectLLM(spec *harness.Spec, choice, from, region string, reserved map[string]bool) (llmChoice, error) {
	choice = strings.ToLower(strings.TrimSpace(choice))
	if choice == "" {
		choice = LLMAuto
	}
	if from == "" {
		from = llmFromFlag
	}
	if region == "" {
		region = firstNonEmpty(a.Getenv("AWS_REGION"), a.Getenv("AWS_DEFAULT_REGION"))
	}
	cands := a.llmCandidates(spec)
	// A --credential binding of the model's own variable wins.
	for _, c := range cands {
		if reserved[c.envName] && (choice == LLMAuto || choice == LLMNone || c.llm == choice) {
			return llmChoice{Note: c.envName + " comes from --credential"}, nil
		}
	}
	for _, name := range modelKeyVariables[spec.Name] {
		if reserved[name] && (choice == LLMAuto || choice == LLMNone) {
			return llmChoice{Note: name + " comes from --credential"}, nil
		}
	}
	if choice == LLMNone {
		return llmChoice{Note: "no model credential is shared (" + from + " none); " + insideLoginCaveat}, nil
	}
	known := choice == LLMAuto
	for _, c := range cands {
		if c.llm == choice {
			known = true
		}
	}
	if !known {
		return llmChoice{}, fmt.Errorf("%s %s is not available for %s (choose auto, none or one of its providers)", from, choice, spec.DisplayName)
	}
	for _, c := range cands {
		if choice != LLMAuto && c.llm != choice {
			continue
		}
		if reserved[c.envName] {
			return llmChoice{Note: c.envName + " is bound by --credential"}, nil
		}
		v := c.value()
		if c.llm == LLMBedrock && choice == LLMBedrock {
			var err error
			v, err = a.mintBedrockKey(region)
			if err != nil {
				return llmChoice{}, err
			}
		}
		if v == "" {
			continue
		}
		now := time.Now()
		if a.Now != nil {
			now = a.Now()
		}
		if err := expiredBedrockKey(c.source, v, now); err != nil {
			return llmChoice{}, err
		}
		cred := &sandboxapi.LLMCredential{Profile: c.profile, Credentials: map[string]string{c.envName: v}}
		if c.llm == LLMBedrock {
			cred.BedrockRegion = region
			cred.HostMintedBedrock = choice == LLMBedrock
		}
		cp, err := spec.CredentialProfile(c.profile, cred.BedrockRegion)
		if err != nil {
			return llmChoice{}, err
		}
		return llmChoice{Credential: cred, Source: c.source, Hosts: cp.Hosts}, nil
	}
	if choice != LLMAuto {
		hint := a.llmHint(spec, choice)
		if from == llmFromConfig {
			hint += "; `--llm auto` overrides sandbox.llm for one run"
		}
		return llmChoice{}, fmt.Errorf("%s %s: no credential found (%s)", from, choice, hint)
	}
	return llmChoice{Note: "no model credential found (" + a.llmHint(spec, choice) + "); " + insideLoginCaveat}, nil
}

// currentModelCredential is the model credential the environment holds now
// for the profile sb was created with, which a start hands the sandbox's
// provider (a key renewed since the sandbox was created); nil when sb took
// none, or the variable is unset now.
func (a *App) currentModelCredential(sb *sandboxapi.Sandbox) (*sandboxapi.LLMCredential, error) {
	spec, ok := harness.Get(sb.Harness)
	if !ok || sb.Launch.CredentialProfile == "" {
		return nil, nil
	}
	for _, c := range a.llmCandidates(spec) {
		if c.profile != sb.Launch.CredentialProfile {
			continue
		}
		v := c.value()
		if c.llm == LLMBedrock && sb.Launch.HostMintedBedrock {
			var err error
			v, err = a.mintBedrockKey(sb.Launch.BedrockRegion)
			if err != nil {
				return nil, err
			}
		}
		if v != "" {
			return &sandboxapi.LLMCredential{Profile: c.profile, Credentials: map[string]string{c.envName: v}, BedrockRegion: sb.Launch.BedrockRegion, HostMintedBedrock: sb.Launch.HostMintedBedrock}, nil
		}
	}
	return nil, nil
}

// insideLoginCaveat is what a login inside the sandbox costs: unlike a
// shared credential, which the sandbox sees only as a placeholder, the
// token it stores is real, and the agent can read it and send it out.
const insideLoginCaveat = "a login inside the sandbox stores a real token the agent can read"

// sandboxLLM is the banner's model line for a sandbox that exists: what the
// run that created it shared (run, its record), else the provider profile
// it was created with, named by the variable a run shares for it, whose
// placeholder resolves only at the profile's hosts.
func (a *App) sandboxLLM(spec *harness.Spec, sb *sandboxapi.Sandbox, run *runLaunch, managed *sandboxapi.ManagedStatus, managedKnown bool) llmChoice {
	id := sb.Launch.CredentialProfile
	if id == "" && run != nil && run.ModelNote != "" && !strings.HasPrefix(run.ModelNote, "no model credential found (") {
		return llmChoice{Note: run.ModelNote}
	}
	if id == "" {
		candidates := a.llmCandidates(spec)
		keyPresent := slices.ContainsFunc(candidates, func(c llmCandidate) bool { return c.value() != "" })
		var allowed []string
		if keyPresent && !managedKnown {
			return llmChoice{Note: "this sandbox was created without a model credential; check sandbox status before deleting and recreating it"}
		}
		if keyPresent && managed != nil {
			if a.ManagedAccountPolicy == nil {
				return llmChoice{Note: "this sandbox was created without a model credential; check your sandbox policy before deleting and recreating it"}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			policy, err := a.ManagedAccountPolicy(ctx, spec.Name)
			cancel()
			if err != nil || policy == nil {
				return llmChoice{Note: "this sandbox was created without a model credential; check your sandbox policy before deleting and recreating it"}
			}
			if !policy.Allowed {
				return llmChoice{Note: "this sandbox was created without a model credential; your sandbox policy does not allow a new run"}
			}
			allowed = policy.AllowedCredentials
		}
		for _, c := range candidates {
			if c.value() != "" {
				if len(allowed) != 0 && !slices.ContainsFunc(allowed, func(name string) bool { return strings.EqualFold(name, c.llm) }) {
					continue
				}
				note := "this sandbox was created without a model credential; delete it and run again with the key set"
				if sb.WorkdirMode == "copy" {
					note = "this sandbox was created without a model credential; save any work with " + CommandName + " pull " + sb.Name + " --branch or --patch-out FILE, then delete it and run again with the key set"
				}
				return llmChoice{Note: note}
			}
		}
		if keyPresent && len(allowed) != 0 {
			return llmChoice{Note: "this sandbox was created without a model credential; the available key is not allowed by your sandbox policy"}
		}
	}
	if run != nil {
		switch {
		case run.ModelSource != "" && id != "":
			return llmChoice{Credential: &sandboxapi.LLMCredential{Profile: id}, Source: run.ModelSource, Hosts: run.ModelHosts}
		}
	}
	if id == "" {
		if run != nil {
			return llmChoice{Note: run.ModelNote}
		}
		return llmChoice{}
	}
	cp, err := spec.CredentialProfile(id, sb.Launch.BedrockRegion)
	if err != nil || len(cp.Hosts) == 0 {
		return llmChoice{Note: id}
	}
	source := strings.TrimPrefix(id, "defenseclaw-") + " credential"
	for _, c := range a.llmCandidates(spec) {
		if c.profile == id {
			source = c.source
			break
		}
	}
	return llmChoice{Credential: &sandboxapi.LLMCredential{Profile: id}, Source: source, Hosts: cp.Hosts}
}

// llmHint says how to give a run spec's model credential; under auto, an
// Amazon Bedrock key comes last, as detectLLM tries it.
func (a *App) llmHint(spec *harness.Spec, choice string) string {
	hint := a.providerHint(spec, choice)
	if choice == LLMAuto && slices.ContainsFunc(a.llmCandidates(spec), func(c llmCandidate) bool { return c.llm == LLMBedrock }) {
		hint += ", or set " + EnvBedrockToken + " for Amazon Bedrock"
	}
	return hint
}

// providerHint is llmHint without the Bedrock alternative of auto. A
// named provider's hint names only that provider's key: with it chosen, no
// other key is shared, and a run without it is refused, so there is no
// sandbox to log in inside.
func (a *App) providerHint(spec *harness.Spec, choice string) string {
	switch harnessName := spec.Name; {
	case choice == LLMBedrock:
		return "configure AWS credentials on this host (AWS_PROFILE or the default credential chain)"
	case choice == LLMAnthropic:
		return "set ANTHROPIC_API_KEY"
	case choice == LLMClaudeOAuth:
		return "set CLAUDE_CODE_OAUTH_TOKEN from " + a.claudeSetupToken(spec)
	case choice == LLMOpenAI, harnessName == "codex" && choice == LLMAuto:
		// A key a host `codex login --with-api-key` stored is found too,
		// but naming that login here read as a second way to log in next
		// to the login inside the sandbox the callers add.
		return "set OPENAI_API_KEY"
	case choice == LLMGemini:
		return "set GEMINI_API_KEY"
	case harnessName == "claudecode":
		// A Claude subscription logs in on this machine: setup-token prints
		// a token the sandbox then sees only as a placeholder. The command
		// runs the Claude Code installed here, outside the sandbox wrapper.
		// The login inside the sandbox is the callers' to name: setup and
		// run add it after every harness's hint.
		if _, err := a.LookPath(spec.Command); err != nil {
			return "set ANTHROPIC_API_KEY"
		}
		return "set ANTHROPIC_API_KEY, or CLAUDE_CODE_OAUTH_TOKEN from " + a.claudeSetupToken(spec)
	case harnessName == "opencode":
		return "set ANTHROPIC_API_KEY or OPENAI_API_KEY"
	case harnessName == "copilot":
		return "set ANTHROPIC_API_KEY"
	case harnessName == "hermes":
		return "set OPENAI_API_KEY or ANTHROPIC_API_KEY"
	case harnessName == "antigravity":
		return "set GEMINI_API_KEY"
	}
	return "set the provider's API key"
}

// claudeSetupToken is the command that prints a Claude subscription's
// CLAUDE_CODE_OAUTH_TOKEN on this machine, past the shell wrapper when it
// is on.
func (a *App) claudeSetupToken(spec *harness.Spec) string {
	if a.Cfg != nil && slices.Contains(a.Cfg.Sandbox.Wrappers, spec.Name) {
		return "`" + wrapper.EnvBypass + "=1 claude setup-token`"
	}
	return "`claude setup-token`"
}

// mountedSettingsHarnesses are the display names of those of the harnesses
// names whose per-run DefenseClaw settings a docker sandbox takes as
// read-only bind mounts (Claude Code, Codex): on a docker gateway without
// bind mounts none of their sandboxes can start, a --copy run included.
func mountedSettingsHarnesses(names []string) []string {
	var out []string
	for _, h := range names {
		if s, ok := harness.Get(h); ok && mountsSettings(s) {
			out = append(out, s.DisplayName)
		}
	}
	return out
}

// mountsSettings reports a harness whose per-run settings DefenseClaw
// mounts read-only, so its sandbox cannot start without bind mounts.
func mountsSettings(s *harness.Spec) bool {
	_, mounted := s.Provider.(connector.SandboxRunConfigProvider)
	return mounted
}

// codexAuthKey reads the API key a `codex login --with-api-key` stored.
// A ChatGPT login (tokens only) is not shared.
func (a *App) codexAuthKey() string {
	home, err := a.Home()
	if err != nil {
		return ""
	}
	dir := strings.TrimSpace(a.Getenv("CODEX_HOME"))
	if dir == "" || !filepath.IsAbs(dir) {
		dir = filepath.Join(home, ".codex")
	}
	data, err := readSmallFile(filepath.Join(dir, "auth.json"), 1<<20)
	if err != nil {
		return ""
	}
	var auth struct {
		Key *string `json:"OPENAI_API_KEY"`
	}
	if json.Unmarshal(data, &auth) != nil || auth.Key == nil {
		return ""
	}
	return strings.TrimSpace(*auth.Key)
}

func readSmallFile(p string, max int64) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	if info.Size() > max {
		return nil, errors.New("file too large")
	}
	return os.ReadFile(p)
}

var credentialNamePattern = lazyregexp.New(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ParseCredential parses --credential NAME=host[:port]. The secret is the
// value of the variable NAME in this environment.
func (a *App) ParseCredential(spec string) (sandboxapi.CredentialBinding, error) {
	name, host, port, err := parseCredentialTarget(spec)
	if err != nil {
		return sandboxapi.CredentialBinding{}, err
	}
	value := a.Getenv(name)
	if value == "" {
		return sandboxapi.CredentialBinding{}, fmt.Errorf("--credential %s: the variable %s is not set in this shell", spec, name)
	}
	return sandboxapi.CredentialBinding{Name: name, Value: value, Host: host, Port: port}, nil
}

// parseCredentialTarget splits --credential NAME=host[:port] (port 0: the
// default, 443).
func parseCredentialTarget(spec string) (name, host string, port int, err error) {
	name, target, ok := strings.Cut(strings.TrimSpace(spec), "=")
	if !ok || !credentialNamePattern.MatchString(name) || target == "" {
		return "", "", 0, fmt.Errorf("--credential %q: use NAME=host[:port]", spec)
	}
	if strings.Contains(target, "://") {
		return "", "", 0, fmt.Errorf("--credential %q: name a host, not a URL (like %s=api.stripe.com or %s=host:8443)", spec, name, name)
	}
	host = target
	if h, p, err := net.SplitHostPort(target); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", "", 0, fmt.Errorf("--credential %q: invalid port", spec)
		}
		host, port = h, n
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || strings.ContainsAny(host, "/*@ ") {
		return "", "", 0, fmt.Errorf("--credential %q: name one host, like api.stripe.com", spec)
	}
	return name, host, port, nil
}

// grantMatches reports whether --credential spec asks for exactly the
// binding c: the same name, host and port.
func grantMatches(spec string, c sandboxapi.CredentialGrant) bool {
	name, host, port, err := parseCredentialTarget(spec)
	if err != nil {
		return false
	}
	orDefault := func(p int) int {
		if p == 0 {
			return 443
		}
		return p
	}
	return name == c.Name && host == c.Host && orDefault(port) == orDefault(c.Port)
}

// githubToken finds the user's GitHub token for --github-write.
func (a *App) githubToken() string {
	return firstNonEmpty(a.Getenv("GH_TOKEN"), a.Getenv("GITHUB_TOKEN"))
}

// ParseEnv parses --env KEY=VALUE.
func ParseEnv(list []string) (map[string]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := map[string]string{}
	for _, kv := range list {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !credentialNamePattern.MatchString(k) {
			return nil, fmt.Errorf("--env %q: use KEY=VALUE", kv)
		}
		out[k] = v
	}
	return out, nil
}

// secretWords are the words of a variable name that say it holds a
// secret.
var secretWords = []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "APIKEY", "API_KEY", "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL", "CREDENTIALS"}

// secretLooking reports a variable name that says it holds a secret (an
// API key, a token, a password): KIRO_API_KEY, GITHUB_TOKEN, DB_PASSWORD.
func secretLooking(name string) bool {
	n := strings.ToUpper(name)
	if strings.HasSuffix(n, "_KEY") {
		return true
	}
	for _, w := range secretWords {
		if n == w || strings.HasSuffix(n, "_"+w) || strings.HasPrefix(n, w+"_") || strings.Contains(n, "_"+w+"_") {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
