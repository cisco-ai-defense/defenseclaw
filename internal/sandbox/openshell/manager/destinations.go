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
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/destinations"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sensor/catalog"
)

// Destinations: what each sandbox reaches, or tries to reach, on the
// network, and what kind of destination each host is. Two boundaries see a
// sandbox's traffic: the DefenseClaw egress proxy (its web egress, which
// egress.Counter counts per binding and the proxy's events name with their
// category) and OpenShell's own (the direct connections, the model
// endpoint's among them, which its OCSF NET and HTTP records name with the
// binary and the policy rule). Their observations are merged per host into
// one table per sandbox (internal/sandbox/destinations), kept across daemon
// restarts and stops in
// <data_dir>/sandboxes/<name>/destinations.json (written within
// destinationFlushEvery of a change and when the sandbox stops; a delete
// removes it).
//
// What kind of destination each host is: package destinations.

const (
	destinationsFile      = "destinations.json"
	destinationFlushEvery = time.Minute
	// proxyOpenWindow is how far apart a proxied request and the OpenShell
	// record of its connection come (destinations.ProxyOpenWindow); the
	// egress proxy's audit pairs within it too.
	proxyOpenWindow = destinations.ProxyOpenWindow
)

// ProcessLookup resolves a sandbox process to its lineage: the process
// first, then its parent and theirs. Manager.Lineage, the opt-in process
// tree (observe.process_tree, processes.go), implements it: a sandbox whose
// tree is off has destinations without lineage.
type ProcessLookup interface {
	Lineage(sandboxName string, pid int) []ProcessRef
	// LineageAt resolves a pid-less connection against the process image
	// running at that time; nil when the image is unknown or ambiguous.
	LineageAt(sandboxName, exe string, at time.Time) []ProcessRef
}

// ProcessRef is one process of a lineage, as the process index saw it in
// the sandbox. Exe and Comm are what the workload reports.
type ProcessRef struct {
	PID, PPID int
	Exe, Comm string
	Start     time.Time
}

// lineage is pid's lineage in the sandbox, nil without a process index.
// exe is the binary the record that named pid reported: an index that tells
// process images apart (Manager.LineageFor, with the kernel feed's records)
// takes only a process that ran it.
func (m *Manager) lineage(sandbox string, pid int, exe string) []sandboxapi.DestinationProcess {
	if m.procs == nil || pid <= 0 {
		return nil
	}
	var refs []ProcessRef
	if keyed, ok := m.procs.(interface {
		LineageFor(sandboxName string, pid int, exe string) []ProcessRef
	}); ok {
		refs = keyed.LineageFor(sandbox, pid, exe)
	} else {
		refs = m.procs.Lineage(sandbox, pid)
	}
	return destinationLineage(refs)
}

func destinationLineage(refs []ProcessRef) []sandboxapi.DestinationProcess {
	if len(refs) == 0 {
		return nil
	}
	out := make([]sandboxapi.DestinationProcess, 0, len(refs))
	for _, p := range refs {
		out = append(out, sandboxapi.DestinationProcess{PID: p.PID, PPID: p.PPID,
			Exe: sandboxapi.DisplayText(truncate(p.Exe, destinations.MaxText)), Comm: sandboxapi.DisplayText(truncate(p.Comm, destinations.MaxText)),
			Start: p.Start})
	}
	return out
}

func (m *Manager) actorLineage(sandbox, binary string, pid int, at time.Time) []sandboxapi.DestinationProcess {
	if binary == "" || m.procs == nil {
		return nil
	}
	if pid > 0 {
		return m.lineage(sandbox, pid, binary)
	}
	// A program image running then is a guess: one under DefenseClaw's own
	// hook is not the agent's connection (GAP-0404).
	if lineage := destinationLineage(m.procs.LineageAt(sandbox, binary, at)); !destinations.OwnHookLineage(lineage) {
		return lineage
	}
	return nil
}

// destinationInfo is what classifying and reporting a sandbox's
// destinations needs of its box.
type destinationInfo struct {
	name, harness, bindingID string
	session                  int
	id                       audit.SandboxIdentity
	gone                     bool
	// credentialHosts are the endpoints of the sandbox's --credential
	// bindings that are not also its model provider's.
	credentialHosts []string
	// llm names the sandbox's model provider (llmProviderName).
	llm string
}

// llmProviderName names the provider of a --llm credential profile
// template: what the view calls the sandbox's model provider. Never
// OpenShell's provider rule, which DefenseClaw names after the sandbox
// (_provider_<name>_llm), and not only the catalog, which knows no Amazon
// Bedrock host.
func llmProviderName(template string) string {
	switch template {
	case profiles.AnthropicID, profiles.ClaudeOAuthID, profiles.OpenCodeAnthropicID, profiles.CopilotAnthropicID:
		return "Anthropic"
	case profiles.OpenAIID, profiles.OpenCodeOpenAIID:
		return "OpenAI"
	case profiles.ClaudeBedrockMantleID, profiles.CodexBedrockMantleID, profiles.OpenCodeBedrockMantleID,
		profiles.CopilotBedrockMantleID, profiles.BedrockMantleOpenAIID:
		return "Amazon Bedrock"
	case profiles.GeminiID:
		return "Google Gemini"
	case profiles.CopilotGitHubID:
		return "GitHub Copilot"
	case profiles.AmpID:
		return "Amp"
	case profiles.CursorID:
		return "Cursor"
	case profiles.KiroID:
		return "Kiro"
	}
	return ""
}

func (m *Manager) destinationInfo(b *liveSandbox) destinationInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	info := destinationInfo{name: b.rec.Name, harness: b.rec.Harness, bindingID: b.rec.BindingID, session: b.rec.Sessions,
		id: b.identity(), gone: b.deleted || b.retained, llm: llmProviderName(b.rec.CredentialProfile)}
	var modelHosts []string
	for _, ep := range b.rec.ProviderEndpoints {
		if ep.Role == roleLLM {
			modelHosts = append(modelHosts, ep.Host)
		}
	}
	for _, ep := range b.rec.ProviderEndpoints {
		if ep.Role == roleCredential && !slices.Contains(modelHosts, ep.Host) {
			info.credentialHosts = append(info.credentialHosts, ep.Host)
		}
	}
	return info
}

// destinationCatalog is the shared AI provider catalog; nil (logged once)
// when it cannot be built, which leaves every host unclassified as AI.
func (m *Manager) destinationCatalog() *catalog.Catalog {
	m.catalogOnce.Do(func() {
		c, err := catalog.Shared()
		if err != nil {
			m.logf("the AI provider catalog is unavailable, so sandbox destinations are not classified as AI: %v", err)
		}
		m.catalog = c
	})
	return m.catalog
}

// tableLocked returns name's table, making an empty one; nil once a delete
// dropped it (dropDestinations), until the sandbox is forgotten. Callers
// hold destMu.
func (m *Manager) tableLocked(name string) *destinations.Table {
	t, ok := m.dests[name]
	if !ok {
		t = destinations.NewTable()
		m.dests[name] = t
	}
	return t
}

// relayedOpen identifies the local proxy's interpreter. Its connection to
// the egress proxy says nothing about the program behind that proxy, so the
// shared destinations aggregator must leave the request unattributed.
func relayedOpen(binary string, lineage []sandboxapi.DestinationProcess) bool {
	if path.Dir(binary) != "/usr/bin" || !pythonInterpreterAlias("/usr/bin/python3", binary) && path.Base(binary) != "python3" {
		return false
	}
	return len(lineage) == 0 || lineage[0].Comm == harness.LocalProxyComm
}

// observeDestination folds one boundary's sighting into the sandbox's
// destinations and reports shadow AI. A rule that is one of the sandbox's
// OpenShell provider rules marks the model provider (or a --credential
// binding's endpoint).
func (m *Manager) observeDestination(ctx context.Context, b *liveSandbox, s destinations.Sighting) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Host)), ".")
	if b == nil || host == "" || len(host) > 253 {
		return
	}
	info := m.destinationInfo(b)
	if info.gone {
		return
	}
	lineage := m.actorLineage(info.name, s.Binary, s.PID, s.At)
	s.Host, s.Credential = host, slices.Contains(info.credentialHosts, host)
	s.ProviderRule = strings.HasPrefix(s.Rule, providerRulePrefix)
	m.destMu.Lock()
	var shadow *destinations.Shadow
	if t := m.tableLocked(info.name); t != nil {
		shadow = t.Observe(m.destinationCatalog(), s, info.harness, info.session, lineage, m.now())
	}
	m.destMu.Unlock()
	if shadow != nil {
		m.shadowAI(ctx, info, host, s.Port, shadow.Kind, shadow.Provider, shadow.Binary, shadow.Reached, s.At)
	}
}

// shadowAI records and shows a shadow AI destination of the sandbox. The
// host and binary come from the sandbox (a CONNECT target, an OCSF record),
// so the finding's title, description and evidence show them made safe for
// a terminal; the raw host is only checked for the block command, and the
// target reference keeps it only when it is an identifier.
func (m *Manager) shadowAI(ctx context.Context, info destinationInfo, host string, port int, kind, provider, binary string, reached bool, at time.Time) {
	shown := sandboxapi.DisplayText(host)
	what := "an AI API of " + firstNonEmpty(provider, shown)
	if kind == sandboxapi.DestinationUnknownAI {
		what = "a host that looks like an AI inference endpoint the AI provider catalog does not know"
	}
	severity, title, did := "LOW", "Shadow AI: the sandbox tried to reach "+firstNonEmpty(provider, shown), "tried to reach"
	if reached {
		severity, title, did = "MEDIUM", "Shadow AI: the sandbox reached "+firstNonEmpty(provider, shown), "reached"
	}
	remediation := shadowRemediation(info.name, host, reached)
	evidence := fmt.Sprintf("host=%s kind=%s", sandboxapi.HostPort(shown, port), kind)
	if provider != "" {
		evidence += " provider=" + provider
	}
	if binary != "" {
		evidence += " binary=" + sandboxapi.DisplayText(binary)
	}
	m.tel.RecordSandboxFinding(ctx, audit.SandboxFindingEvent{
		Sandbox: info.id, Kind: audit.SandboxFindingShadowAI, Severity: severity, Title: truncate(title, 256),
		Description: truncate(fmt.Sprintf("%s %s %s, %s, which is neither its model provider nor its harness's vendor.",
			info.name, did, shown, what), 1024),
		Evidence: truncate(evidence, 512), TargetRef: host, Timestamp: at, Remediation: remediation,
	})
	m.feed.Publish(sandboxapi.ActivityEvent{Time: at, Kind: sandboxapi.ActivityFinding, Sandbox: info.name, Host: host, Port: port,
		Severity: severity, Reason: sandboxapi.ReasonShadowAI,
		Message: truncate("⚠ shadow AI: "+did+" "+sandboxapi.HostPort(shown, port)+" ("+firstNonEmpty(provider, "unknown AI endpoint")+")", 300)})
}

// shadowRemediation is a shadow AI finding's remediation for sandbox name.
// The host comes from the sandbox (a CONNECT target, an OCSF record), so it
// goes into the block command a user copies only as a host name or an IP
// address in canonical form, which a shell reads literally; any other
// spelling is shown made safe for a terminal, without the command.
func shadowRemediation(name, host string, reached bool) string {
	shown, look := sandboxapi.DisplayText(host), " (`defenseclaw sandbox destinations "+name+"`); "
	if !reached {
		return "Check what in the sandbox tries to call " + shown + look + "the policy refused it, so nothing reached it."
	}
	check := "Check what in the sandbox calls " + shown + look + "if it is not expected, "
	if p, err := config.ParseOpenShellEgressPattern(host); err == nil && !p.Wildcard &&
		(!p.Prefix.IsValid() || p.Prefix.IsSingleIP()) && p.String() == host {
		return check + "block it: defenseclaw sandbox policy block " + host + "."
	}
	return check + "add it to sandbox.egress.block."
}

// observeInference counts a model call OpenShell's inference route
// reported.
func (m *Manager) observeInference(b *liveSandbox, provider, model string, failed bool, at time.Time) {
	info := m.destinationInfo(b)
	if info.gone || (provider == "" && model == "") {
		return
	}
	m.destMu.Lock()
	defer m.destMu.Unlock()
	if t := m.tableLocked(info.name); t != nil {
		t.Inference(provider, model, failed, at)
	}
}

// destinationFailed counts a tunnel or request of b's that the egress
// proxy allowed and could not complete upstream (the sandbox got a 502 or
// 504: the host refused or reset the connection, did not answer, or its
// name did not resolve), which the proxy's counter does not count. It
// reports whether that is the host's first failure since the daemon
// started, which the feed shows: an outage is not a policy block, and the
// destination's clean record hid it (GAP-0284). A host that never answered
// gets its row here: the proxy reports nothing else of a request whose dial
// failed (GAP-0340: a name that did not resolve was only in the audit).
func (m *Manager) destinationFailed(b *liveSandbox, e egress.Event) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e.Host)), ".")
	if b == nil || host == "" || len(host) > 253 {
		return false
	}
	info := m.destinationInfo(b)
	if info.gone {
		return false
	}
	m.destMu.Lock()
	defer m.destMu.Unlock()
	t := m.tableLocked(info.name)
	if t == nil {
		return false
	}
	return t.Failed(m.destinationCatalog(), host, e.Port, e.Time, string(e.Category), info.harness)
}

// upstreamFailure says in a few words why the proxy could not complete a
// request upstream: its error, or the gateway status the sandbox got.
func upstreamFailure(e egress.Event) string {
	why := strings.ToLower(firstNonEmpty(e.Error, e.Reason))
	switch {
	case e.Status == http.StatusGatewayTimeout || strings.Contains(why, "timeout") || strings.Contains(why, "deadline"):
		return "it did not answer in time"
	case strings.Contains(why, "no such host") || strings.Contains(why, "server misbehaving") || strings.Contains(why, "dns"):
		return "its name did not resolve"
	case strings.Contains(why, "refused"):
		return "it refused the connection"
	case strings.Contains(why, "reset") || strings.Contains(why, "broken pipe") || strings.Contains(why, "eof"):
		return "it dropped the connection"
	case why != "":
		return truncate(sandboxapi.DisplayText(firstNonEmpty(e.Error, e.Reason)), 120)
	}
	return "it could not be reached"
}

// touchDestinations marks a sandbox's table changed: the proxy counted
// more for it.
func (m *Manager) touchDestinations(name string) {
	m.destMu.Lock()
	if t := m.dests[name]; t != nil {
		t.Dirty = true
	}
	m.destMu.Unlock()
}

// proxyStats is the egress proxy counter's view of a binding, by host.
func (m *Manager) proxyStats(bindingID string) map[string]egress.DestinationStats {
	m.mu.Lock()
	proxy := m.proxy
	m.mu.Unlock()
	if proxy == nil || proxy.Counter() == nil || bindingID == "" {
		return nil
	}
	out := map[string]egress.DestinationStats{}
	for _, d := range proxy.Counter().DestinationsFor(bindingID) {
		out[strings.ToLower(d.Host)] = d
	}
	return out
}

// Destinations returns a sandbox's destinations view.
func (m *Manager) Destinations(_ context.Context, name string) (*sandboxapi.Destinations, error) {
	b, err := m.box(name)
	if err != nil {
		return nil, err
	}
	info := m.destinationInfo(b)
	live := m.proxyStats(info.bindingID)
	m.mu.Lock()
	opens := slices.Clone(b.proxyOpens)
	m.mu.Unlock()
	now := m.now()
	m.destMu.Lock()
	out := &sandboxapi.Destinations{Name: info.name, Harness: info.harness, Destinations: []sandboxapi.DestinationRow{}}
	t := m.dests[info.name]
	if t == nil && len(live) > 0 {
		t = m.tableLocked(info.name)
	}
	if t != nil {
		t.MergeLive(m.destinationCatalog(), live, info.harness)
		rows, models, dropped := t.View(info.harness, info.llm, opens, now)
		out.Destinations = append(out.Destinations, rows...)
		out.Models, out.Dropped = models, dropped
	}
	m.destMu.Unlock()
	slices.SortFunc(out.Destinations, func(a, b sandboxapi.DestinationRow) int {
		return cmp.Or(cmp.Compare(destinations.Rank(a.Kind), destinations.Rank(b.Kind)), b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.Host, b.Host))
	})
	slices.SortFunc(out.Models, func(a, b sandboxapi.ModelUse) int {
		return cmp.Or(cmp.Compare(b.Calls, a.Calls), cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Model, b.Model))
	})
	return out, nil
}

// egressSummary is a sandbox's Egress status line, summed up from its
// destinations, which are kept across daemon restarts (a summary of the
// proxy counter and OpenShell refusals since the daemon started read 0
// after a restart next to an AI summary that did not, GAP-0100): the hosts
// the proxy reached, those either boundary refused at least once and the
// refused requests, the bytes, and the AI destinations.
func (m *Manager) egressSummary(name, harnessName string, live map[string]egress.DestinationStats) sandboxapi.EgressStats {
	m.destMu.Lock()
	defer m.destMu.Unlock()
	t := m.dests[name]
	if t == nil && len(live) > 0 {
		t = m.tableLocked(name)
	}
	if t == nil {
		return sandboxapi.EgressStats{}
	}
	t.MergeLive(m.destinationCatalog(), live, harnessName)
	return t.Summary(harnessName)
}

// destinationsPath is where a sandbox's destinations table is kept.
func (m *Manager) destinationsPath(name string) (string, bool) {
	if !openshell.ValidSandboxName(name) || name == recordDirName {
		return "", false
	}
	return filepath.Join(m.opts.DataDir, "sandboxes", name, destinationsFile), true
}

// flushDestinations writes the tables that changed since their last write
// (only name's, when given) with the proxy counter's current counts. It
// writes under destMu, so a delete's dropDestinations never sees its file
// come back.
func (m *Manager) flushDestinations(only string) {
	m.mu.Lock()
	type target struct {
		name, harness, bindingID string
		opens                    []destinations.Open
	}
	var targets []target
	for name, b := range m.boxes {
		if (only == "" || name == only) && !b.deleted && !b.retained && !b.creating {
			targets = append(targets, target{name, b.rec.Harness, b.rec.BindingID, slices.Clone(b.proxyOpens)})
		}
	}
	m.mu.Unlock()
	now := m.now()
	for _, tg := range targets {
		path, ok := m.destinationsPath(tg.name)
		if !ok {
			continue
		}
		live := m.proxyStats(tg.bindingID)
		m.destMu.Lock()
		if t := m.dests[tg.name]; t != nil {
			t.MergeLive(m.destinationCatalog(), live, tg.harness)
			t.Attribute(tg.opens, now)
			if t.Dirty {
				if err := m.writeDestinationsLocked(path, tg.name, t); err != nil {
					m.logf("keep the destinations of %s: %v", tg.name, err)
				} else {
					t.Dirty = false
				}
			}
		}
		m.destMu.Unlock()
	}
}

// writeDestinationsLocked keeps t at path. Callers hold destMu.
func (m *Manager) writeDestinationsLocked(path, name string, t *destinations.Table) error {
	data, err := t.Marshal(name, m.now())
	if err != nil {
		return err
	}
	return safefile.WritePrivate(path, data)
}

// loadDestinations reads a sandbox's kept destinations table; nil when it
// has none or it is unreadable (logged).
func (m *Manager) loadDestinations(name string) *destinations.Table {
	path, ok := m.destinationsPath(name)
	if !ok {
		return nil
	}
	data, err := safefile.ReadRegularFileBounded(path, destinations.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var t *destinations.Table
	if err == nil {
		t, err = destinations.Unmarshal(data, name, m.destinationCatalog(), maxLineageDepth)
	}
	if err != nil {
		m.logf("sandbox %s: the kept destinations are unreadable and start over: %v", name, err)
		return nil
	}
	return t
}

// dropDestinations forgets a deleted sandbox's destinations: its table, its
// kept file and what the proxy counter counted for its binding. The table
// stays dropped (nil) until forget: a refusal the egress sink still holds,
// or a late OpenShell record, must neither bring it back nor write the file
// again before the sandbox's directory goes.
func (m *Manager) dropDestinations(name, bindingID string) error {
	m.mu.Lock()
	proxy := m.proxy
	m.mu.Unlock()
	if proxy != nil && proxy.Counter() != nil && bindingID != "" {
		proxy.Counter().Forget(bindingID)
	}
	m.destMu.Lock()
	defer m.destMu.Unlock()
	m.dests[name] = nil
	if path, ok := m.destinationsPath(name); ok {
		if err := removeIfExists(path); err != nil {
			return fmt.Errorf("remove the destinations of %s: %w", name, err)
		}
	}
	return nil
}
