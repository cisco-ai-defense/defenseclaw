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

package manager

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/triage"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

const (
	maxCredentials = 16
	maxExtraEnv    = 64
	maxEnvValue    = 4096
)

var credHostPattern = lazyregexp.New(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// llmPlan is the harness LLM credential the user consented to share
// (credplan.LLM) and the OpenShell provider profile that delivers it.
type llmPlan struct {
	credplan.LLM
	profile profiles.Profile
}

// planLLM validates the requested LLM credential against the harness's
// supported profiles (credplan.PlanLLM), with the OpenShell provider
// profile pinned to the image's probed network binaries.
func planLLM(spec *harness.Spec, req *sandboxapi.LLMCredential, binaries []string) (*llmPlan, error) {
	var p profiles.Profile
	plan, err := credplan.PlanLLM(spec, req, func(id string) ([]credplan.Var, error) {
		if len(binaries) == 0 {
			return nil, sandboxapi.Errorf(sandboxapi.CodeImageUnavailable, "the overlay image recorded no network binaries to pin the %s credential to", id)
		}
		var err error
		if p, err = profiles.Render(id, profiles.Input{Binaries: binaries, BedrockRegion: req.BedrockRegion}); err != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%v", err)
		}
		var vars []credplan.Var
		for _, c := range p.Spec.Credentials {
			for _, env := range c.EnvVars {
				vars = append(vars, credplan.Var{Env: env, Required: c.Required})
			}
		}
		return vars, nil
	})
	if plan == nil || err != nil {
		return nil, err
	}
	return &llmPlan{LLM: *plan, profile: p}, nil
}

// credentialPlan is one validated --credential binding.
type credentialPlan struct {
	binding sandboxapi.CredentialBinding
	profile profiles.Profile
}

// planCredentials validates --credential bindings: each placeholder may
// only resolve at an endpoint the sandbox could be approved to reach
// directly, which is exactly what its provider rule opens. OpenShell only:
// Strands Box refuses --credential (a documented Preview limit).
func planCredentials(eff *packs.Effective, list []sandboxapi.CredentialBinding, reservedNames map[string]bool) ([]credentialPlan, error) {
	if len(list) > maxCredentials {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "at most %d credentials may be bound", maxCredentials)
	}
	seen := map[string]bool{}
	var out []credentialPlan
	for _, c := range list {
		c.Name = strings.TrimSpace(c.Name)
		c.Host = triage.NormalizeHost(c.Host)
		if c.Port == 0 {
			c.Port = 443
		}
		switch {
		case !credplan.ValidEnvName(c.Name) || credplan.ReservedEnvName(c.Name) || reservedNames[c.Name]:
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential name %q is not allowed", c.Name)
		case seen[c.Name]:
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential %s is bound twice", c.Name)
		case !credplan.ValidSecretValue(c.Value):
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential %s is empty or malformed", c.Name)
		case !credHostPattern.MatchString(c.Host):
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential %s: %q is not a host name", c.Name, c.Host)
		case c.Port < 1 || c.Port > 65535:
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential %s: invalid port %d", c.Name, c.Port)
		}
		seen[c.Name] = true
		if triage.IsHostLocal(c.Host) && c.Host != packs.OpenShellHostAlias {
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid,
				"credential %s: name the host as %s to bind it to a port on this machine", c.Name, packs.OpenShellHostAlias)
		}
		if err := credentialRefusal(eff, c.Name, c.Host, c.Port); err != nil {
			return nil, err
		}
		p, err := renderCredentialProfile(c)
		if err != nil {
			return nil, err
		}
		out = append(out, credentialPlan{binding: c, profile: p})
	}
	return out, nil
}

// credentialRefusal is why the policy refuses a --credential binding of
// name to host:port (nil when it does not): its provider rule opens the
// endpoint to every binary directly, around the egress proxy, so it is
// held to what the sandbox could be approved to reach directly and to the
// block lists and the blocklist feed.
func credentialRefusal(eff *packs.Effective, name, host string, port int) error {
	if err := triage.CheckApproval(eff, host, port, false); err != nil {
		return err
	}
	if !triage.IsHostLocal(host) {
		if dec := eff.DecideEgress(host, 0); !dec.Allowed {
			switch dec.Rule {
			case packs.RuleAdminBlock, packs.RuleAdminAllowOnly:
				return credplan.AdminEndpointRefusal("credential", host, dec.Rule)
			case packs.RuleBlock, packs.RuleFeed:
				return sandboxapi.Errorf(sandboxapi.CodePolicyViolation,
					"credential %s cannot be bound to %s: it is on the egress blocklist", name, host)
			}
		}
	}
	return nil
}

// credentialsAllowed refuses a create whose --llm or --credential the floor
// does not allow (credplan.Refusal), before anything is imported.
func (m *Manager) credentialsAllowed(ctx context.Context, eff *packs.Effective, req sandboxapi.CreateRequest, name string) error {
	profile := ""
	if req.LLM != nil {
		profile = req.LLM.Profile
	}
	if v := credplan.Refusal(m.floor(eff), profile, len(req.Credentials) > 0); v != nil {
		return m.violationError(ctx, v, name)
	}
	return nil
}

// providerEndpoint is a destination one of a sandbox's providers opens
// directly (its OpenShell provider rule), around the egress proxy: an
// endpoint of the --llm credential's provider profile, or the endpoint of
// a --credential binding. The record keeps them, so every later policy
// resolution judges them again (endpointRefusal).
type providerEndpoint struct {
	// Provider is the OpenShell provider that opens it.
	Provider string `json:"provider"`
	// Role is roleLLM or roleCredential.
	Role string `json:"role"`
	// Name is the --credential variable (credential role).
	Name string `json:"name,omitempty"`
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

// endpointRefusal is why the current policy refuses a provider endpoint.
func endpointRefusal(eff *packs.Effective, ep providerEndpoint) error {
	if ep.Role == roleCredential {
		return credentialRefusal(eff, ep.Name, ep.Host, ep.Port)
	}
	return credplan.ModelEndpointRefusal(eff, ep.Host)
}

// providerEndpoints lists the direct endpoints of a sandbox's providers.
func providerEndpoints(sandbox string, llm *llmPlan, creds []credentialPlan) []providerEndpoint {
	var out []providerEndpoint
	if llm != nil {
		for _, ep := range llm.profile.Spec.Endpoints {
			out = append(out, providerEndpoint{Provider: providerName(sandbox, roleLLM, 0), Role: roleLLM,
				Host: triage.NormalizeHost(ep.Host), Port: int(ep.Port)})
		}
	}
	for i, c := range creds {
		out = append(out, providerEndpoint{Provider: providerName(sandbox, roleCredential, i), Role: roleCredential,
			Name: c.binding.Name, Host: c.binding.Host, Port: c.binding.Port})
	}
	return out
}

func renderCredentialProfile(c sandboxapi.CredentialBinding) (profiles.Profile, error) {
	id := credentialProfileID(c.Name, c.Host, c.Port)
	yaml := fmt.Sprintf(`id: %s
display_name: DefenseClaw credential %s
description: Binds %s to %s:%d only; the sandbox sees a placeholder that OpenShell substitutes in headers and query strings sent there
category: other
inference_capable: false
credentials:
  - name: value
    description: user credential bound with defenseclaw sandbox run --credential
    env_vars: [%s]
    required: true
    auth_style: bearer
    header_name: authorization
endpoints:
  - host: %s
    port: %d
    protocol: rest
    access: full
    enforcement: enforce
binaries: ["/**"]
`, id, c.Name, c.Name, c.Host, c.Port, c.Name, c.Host, c.Port)
	spec, err := profiles.Parse([]byte(yaml))
	if err != nil {
		return profiles.Profile{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "credential %s: %v", c.Name, err)
	}
	return profiles.Profile{ID: id, YAML: []byte(yaml), Spec: spec}, nil
}

// validateExtraEnv checks request env: non-secret, not DefenseClaw's, not
// overriding what the harness artifacts pin.
func validateExtraEnv(extra map[string]string, pinned map[string]string) error {
	if len(extra) > maxExtraEnv {
		return sandboxapi.Errorf(sandboxapi.CodeInvalid, "at most %d extra environment variables", maxExtraEnv)
	}
	for k, v := range extra {
		switch {
		case !credplan.ValidEnvName(k) || credplan.ReservedEnvName(k):
			return sandboxapi.Errorf(sandboxapi.CodeInvalid, "environment variable %q may not be set", k)
		case len(v) > maxEnvValue || strings.ContainsAny(v, "\x00\r\n"):
			return sandboxapi.Errorf(sandboxapi.CodeInvalid, "environment variable %s has a malformed value", k)
		}
		if _, ok := pinned[k]; ok {
			return sandboxapi.Errorf(sandboxapi.CodeInvalid, "environment variable %s is pinned by the %s sandbox image", k, "harness")
		}
	}
	return nil
}

// profileAttempts bounds how often ensureProfile starts over because
// another DefenseClaw daemon imported or updated the same profile under it.
const profileAttempts = 4

// ensureProfile imports p when OpenShell does not have it, and replaces an
// existing profile that differs (network binaries of another image, which
// are merged in, or another release's template). Every global profile
// import closes in-flight connections of running sandboxes, so an
// unchanged profile is never re-imported.
//
// Profiles are gateway-global. A profile's id names everything its
// endpoints depend on (package profiles: the ingress profile is per
// listener, the Mantle profiles per region, dc-cred-* per variable and
// endpoint), so the daemons sharing a gateway share a profile only when
// they need the same endpoints, and an update only ever adds binaries.
// Another daemon may still import or update the same profile concurrently:
// the update names the resource version it replaces, and a race either way
// starts over from what the gateway holds then.
func (m *Manager) ensureProfile(ctx context.Context, gw *Gateway, p profiles.Profile, render func(binaries []string) (profiles.Profile, error)) error {
	m.profileMu.Lock()
	defer m.profileMu.Unlock()
	for attempt := 1; ; attempt++ {
		raced, err := m.ensureProfileOnce(ctx, gw, p, render)
		if err == nil || !raced || attempt == profileAttempts || ctx.Err() != nil {
			return err
		}
		m.logf("provider profile %s changed on the gateway while it was imported; retrying", p.ID)
	}
}

// ensureProfileOnce is one pass of ensureProfile. raced reports that its
// import or update failed while the profile changed on the gateway.
func (m *Manager) ensureProfileOnce(ctx context.Context, gw *Gateway, p profiles.Profile, render func(binaries []string) (profiles.Profile, error)) (raced bool, err error) {
	existing, err := gw.Client.GetProfile(ctx, p.ID)
	switch {
	case openshell.IsNotFound(err):
		if m.opts.Profiles == nil {
			return false, sandboxapi.Errorf(sandboxapi.CodeUnavailable,
				"the OpenShell provider profile %s is not imported; run `defenseclaw sandbox setup`", p.ID)
		}
		m.beforeGlobalImport(ctx, p.ID)
		if err := m.opts.Profiles.Import(ctx, gw.Name, p, 0); err != nil {
			// Another daemon may have imported it first.
			_, gerr := gw.Client.GetProfile(ctx, p.ID)
			return gerr == nil, &sandboxapi.Error{Code: sandboxapi.CodeUpstream, Message: "import provider profile " + p.ID, Detail: err.Error()}
		}
		return false, nil
	case err != nil:
		return false, upstream("get provider profile "+p.ID, err)
	}
	want := p
	if render != nil {
		merged := mergeStrings(profileBinaries(*existing), profileBinaries(p.Spec))
		if !slices.Equal(merged, profileBinaries(p.Spec)) {
			if want, err = render(merged); err != nil {
				return false, err
			}
		}
	}
	if sameProfile(*existing, want.Spec) {
		return false, nil
	}
	if m.opts.Profiles == nil {
		return false, sandboxapi.Errorf(sandboxapi.CodeUnavailable,
			"the OpenShell provider profile %s is out of date; run `defenseclaw sandbox setup`", p.ID)
	}
	if existing.ResourceVersion == 0 {
		return false, sandboxapi.Errorf(sandboxapi.CodeUpstream, "the OpenShell provider profile %s has no resource version to update", p.ID)
	}
	m.logf("updating provider profile %s (running sandboxes briefly lose open connections)", p.ID)
	m.beforeGlobalImport(ctx, p.ID)
	if err := m.opts.Profiles.Import(ctx, gw.Name, want, existing.ResourceVersion); err != nil {
		now, gerr := gw.Client.GetProfile(ctx, p.ID)
		raced = openshell.IsNotFound(gerr) || (gerr == nil && now.ResourceVersion != existing.ResourceVersion)
		return raced, &sandboxapi.Error{Code: sandboxapi.CodeUpstream, Message: "update provider profile " + p.ID, Detail: err.Error()}
	}
	return false, nil
}

// profileQuiesceWait bounds the wait for running sandboxes to go quiet
// before a global profile import; profileQuiesceIdle is how long each must
// have had no hook request open.
const (
	profileQuiesceWait = 30 * time.Second
	profileQuiesceIdle = 2 * time.Second
)

// beforeGlobalImport prepares the running sandboxes for a global provider
// profile import, which closes the in-flight connections of every running
// sandbox, a hook request waiting on a verdict included. Each is told on
// the activity feed, and the import waits (as approvals do, see
// triage.Batcher) until none of them has a hook request open, bounded by
// profileQuiesceWait: a sandbox busy that long gets the import anyway.
func (m *Manager) beforeGlobalImport(ctx context.Context, profileID string) {
	type running struct{ name, bindingID string }
	var list []running
	m.mu.Lock()
	for _, b := range m.boxes {
		if !b.creating && !b.deleted && !b.retained && b.phase == audit.SandboxPhaseReady && b.rec.BindingID != "" {
			list = append(list, running{b.rec.Name, b.rec.BindingID})
		}
	}
	m.mu.Unlock()
	if len(list) == 0 {
		return
	}
	for _, r := range list {
		m.feed.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle, Sandbox: r.name, Reason: "profile_import",
			Message: "a new sandbox imports the provider profile " + profileID + "; this sandbox's open connections are reset once its hooks are quiet"})
	}
	// The import, which follows at once, reloads each one's settings: the
	// connections they make before OpenShell maps their names again are
	// denied, and are no refusals (reloadedLocked, GAP-0379).
	defer func() {
		now := m.now()
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, r := range list {
			if b := m.boxes[r.name]; b != nil && b.rec.BindingID == r.bindingID && b.sessionOn() {
				b.reach.reloaded = now
			}
		}
	}()
	if m.opts.Quiesce == nil {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, profileQuiesceWait)
	defer cancel()
	var wg sync.WaitGroup
	for _, r := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = m.opts.Quiesce.WaitQuiescent(wctx, r.bindingID, profileQuiesceIdle)
		}()
	}
	wg.Wait()
}

func profileBinaries(p openshell.ProviderProfile) []string {
	out := make([]string, 0, len(p.Binaries))
	for _, b := range p.Binaries {
		out = append(out, b.Path)
	}
	sort.Strings(out)
	return out
}

func mergeStrings(a, b []string) []string {
	out := append(append([]string(nil), a...), b...)
	sort.Strings(out)
	return slices.Compact(out)
}

// sameProfile compares what matters for enforcement: endpoint hosts and
// ports, binaries and credential variables. Protocol and access are fixed
// by DefenseClaw's templates and do not survive the SDK's typed form.
func sameProfile(have, want openshell.ProviderProfile) bool {
	if !slices.Equal(profileBinaries(have), profileBinaries(want)) {
		return false
	}
	eps := func(p openshell.ProviderProfile) []string {
		var out []string
		for _, e := range p.Endpoints {
			out = append(out, fmt.Sprintf("%s:%d", strings.ToLower(e.Host), e.Port))
		}
		sort.Strings(out)
		return out
	}
	if !slices.Equal(eps(have), eps(want)) {
		return false
	}
	envs := func(p openshell.ProviderProfile) []string {
		var out []string
		for _, c := range p.Credentials {
			out = append(out, c.EnvVars...)
		}
		sort.Strings(out)
		return out
	}
	return slices.Equal(envs(have), envs(want))
}
