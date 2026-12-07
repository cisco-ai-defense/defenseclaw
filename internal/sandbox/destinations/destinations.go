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

// Package destinations is the per-sandbox destinations aggregator every
// sandbox backend feeds: what a sandbox reaches, or tries to reach, on the
// network, merged per host into one table, and what kind of destination
// each host is. The backend supplies the sightings (the DefenseClaw egress
// proxy's, and its own boundary's: OpenShell's OCSF records, Strands Box's
// records.jsonl), keeps the table across restarts with Marshal and
// Unmarshal, and reports shadow AI from what Observe returns.
//
// A host is told apart in this order: one the backend allowed under the
// model provider's rule is the sandbox's model provider, or the endpoint
// of one of its --credential bindings (credential); a catalogued AI
// provider (internal/sensor/catalog) whose signature is the harness's own
// connector is its vendor's; any other catalogued AI provider is shadow
// AI, and so is a host shaped like an inference endpoint the catalog does
// not know; any other is blocked when it was only ever refused, else takes
// the category the proxy allowed it under (a feed's, such as
// package_registry), else the curated allowlist's category for it, else is
// other. A shadow AI host is reported once per provider per session: while
// the sandbox was only refused it, and again once it reached it.
package destinations

import (
	"cmp"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/triage"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sensor/catalog"
)

const (
	// MaxBytes bounds a kept table: 512 kept hosts can each carry a
	// bounded, 32-process lineage.
	MaxBytes = 32 << 20
	// MaxText bounds every text a sighting brings.
	MaxText    = 256
	maxPorts   = 8
	maxBins    = 4
	maxModels  = 32
	maxHostLen = 253
)

// Shadow AI levels a session reported for a provider.
const (
	shadowNone = iota
	shadowRefused
	shadowReached
)

// Pairing a request of the egress proxy with the connection it came on:
// the proxy sees neither the program nor its socket, and the backend's
// record of the connection names no destination. ProxyOpenWindow bounds
// how far apart the two come; MaxProxyOpens and maxProxyRequests bound
// what a sandbox keeps of each.
const (
	ProxyOpenWindow  = 5 * time.Second
	MaxProxyOpens    = 256
	maxProxyRequests = 16
)

// Table is one sandbox's destinations. The backend guards it.
type Table struct {
	rows   map[string]*Row
	models map[string]*sandboxapi.ModelUse
	// dropped counts the rows evicted, or refused, over
	// sandboxapi.MaxDestinations.
	dropped int
	// Dirty marks a table changed since the backend last kept it.
	Dirty bool
	// shadow is what this session (shadowSession) reported of each shadow
	// AI provider (shadowRefused, shadowReached).
	shadowSession int
	shadow        map[string]int
}

// NewTable is an empty table.
func NewTable() *Table {
	return &Table{rows: map[string]*Row{}, models: map[string]*sandboxapi.ModelUse{}, shadow: map[string]int{}}
}

// Row is one host of a table. The proxy's counts are its counter's: Proxy
// holds what earlier daemon runs (and counters reset since) counted, live
// the counter's last snapshot in this run.
type Row struct {
	Host      string    `json:"host"`
	Ports     []int     `json:"ports,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// Reached marks a host either boundary let the sandbox reach.
	Reached     bool     `json:"reached,omitempty"`
	Sources     []string `json:"sources,omitempty"`
	Connections int64    `json:"connections,omitempty"`
	Refused     int64    `json:"refused,omitempty"`
	ModelTurns  int64    `json:"model_turns,omitempty"`
	// Failed counts the proxy's allowed tunnels and requests that failed
	// upstream (Table.Failed); failNoticed is set once the feed showed
	// the host's first failure of this daemon run.
	Failed      int64 `json:"failed,omitempty"`
	failNoticed bool
	Rule        string `json:"rule,omitempty"`
	// ProviderRule marks a host the backend allowed under a provider rule
	// of the sandbox's model provider, CredentialRule under one of a
	// --credential binding (its endpoint).
	ProviderRule   bool `json:"provider_rule,omitempty"`
	CredentialRule bool `json:"credential_rule,omitempty"`
	// Category is the egress category of the proxy's last allowed request
	// (a feed's, such as package_registry), Refusal that of its last
	// refusal (not_allowlisted, paste_site, ...).
	Category string   `json:"category,omitempty"`
	Refusal  string   `json:"refusal,omitempty"`
	Binaries []string `json:"binaries,omitempty"`
	PID      int      `json:"pid,omitempty"`
	// Lineage is resolved when the actor is recorded. The process tree can
	// later discard an exited image without changing this row's attribution.
	Lineage []sandboxapi.DestinationProcess `json:"lineage,omitempty"`
	Proxy   counts                          `json:"proxy,omitzero"`

	live counts
	// proxyAt are the proxy's requests to the host that no program is
	// named for yet (attributeProxied).
	proxyAt []proxyRequest
	// hit is the catalog's provider of the host, when it has one.
	hit *catalog.Provider
}

// counts are a destination's egress proxy counts.
type counts struct {
	BytesUp   int64 `json:"bytes_up,omitempty"`
	BytesDown int64 `json:"bytes_down,omitempty"`
	Tunnels   int64 `json:"tunnels,omitempty"`
	Blocked   int64 `json:"blocked,omitempty"`
}

func (c counts) add(o counts) counts {
	return counts{c.BytesUp + o.BytesUp, c.BytesDown + o.BytesDown, c.Tunnels + o.Tunnels, c.Blocked + o.Blocked}
}

// total is the row's proxy counts, this run's included.
func (r *Row) total() counts { return r.Proxy.add(r.live) }

// contacted reports a host either boundary let the sandbox reach.
func (r *Row) contacted() bool {
	return r.Reached || r.Connections > 0 || r.total().Tunnels > 0
}

// Sighting is one boundary's observation of a destination.
type Sighting struct {
	Host string
	Port int
	At   time.Time
	// Proxy marks the DefenseClaw proxy's (else the backend's own).
	Proxy  bool
	Denied bool
	// Rule is the backend's policy rule (allowed records), Category the
	// proxy decision's.
	Rule, Category string
	// ProviderRule marks a Rule that is one of the sandbox's provider
	// rules (the model provider's, or a --credential binding's when
	// Credential is set).
	ProviderRule bool
	Binary       string
	PID          int
	// Turn marks a model call among the backend's requests.
	Turn bool
	// Credential marks a host one of the sandbox's --credential bindings
	// names (and its model provider does not).
	Credential bool
	// failed marks a proxy request the policy allowed and the host did not
	// take (Table.Failed).
	failed bool
}

// Open is the backend's record of a connection to the egress proxy: the
// program that opened it, as the workload reports it, and when the record
// came.
type Open struct {
	Binary  string
	PID     int
	At      time.Time
	Lineage []sandboxapi.DestinationProcess
	// Relayed means the named process is an in-sandbox proxy, not the
	// program whose request it forwarded. It cannot identify the actor.
	Relayed bool
}

// proxyRequest is a request of the egress proxy to a row's host that no
// program is named for yet: when it came, and whether the proxy refused it.
type proxyRequest struct {
	at     time.Time
	denied bool
}

// row returns host's row, adding it (at; at the cap in place of another,
// evictable); nil when there is no room.
func (t *Table) row(c *catalog.Catalog, host string, at time.Time, harnessName string) *Row {
	if r := t.rows[host]; r != nil {
		return r
	}
	r := &Row{Host: host, FirstSeen: at, LastSeen: at}
	r.lookup(c)
	if len(t.rows) >= sandboxapi.MaxDestinations {
		t.dropped++
		victim := t.evictable(harnessName, r.hit != nil)
		if victim == nil {
			return nil
		}
		delete(t.rows, victim.Host)
	}
	t.rows[host] = r
	return r
}

// evictable is the row a new one takes the place of at the cap: the least
// recently seen that is no AI destination, else, for a catalogued AI
// provider, the least recently seen unknown_ai row. A workload can make up
// any number of inference-shaped names, but not catalogued providers, so a
// table full of made-up names still records (and reports) a real one.
func (t *Table) evictable(harnessName string, catalogued bool) *Row {
	var oldest, oldestUnknown *Row
	for _, r := range t.rows {
		switch kind, _, _ := r.classify(harnessName); {
		case !isAIKind(kind):
			if oldest == nil || r.LastSeen.Before(oldest.LastSeen) {
				oldest = r
			}
		case catalogued && kind == sandboxapi.DestinationUnknownAI:
			if oldestUnknown == nil || r.LastSeen.Before(oldestUnknown.LastSeen) {
				oldestUnknown = r
			}
		}
	}
	if oldest != nil {
		return oldest
	}
	return oldestUnknown
}

func (r *Row) lookup(c *catalog.Catalog) {
	if c == nil {
		return
	}
	if p, ok := c.Lookup(r.Host); ok {
		r.hit = &p
	}
}

// note folds a sighting into the row and reports whether it selected an actor.
func (r *Row) note(s Sighting) bool {
	if s.At.After(r.LastSeen) {
		r.LastSeen = s.At
	}
	if s.At.Before(r.FirstSeen) {
		r.FirstSeen = s.At
	}
	source := sandboxapi.SourceOpenShell
	if s.Proxy {
		source = sandboxapi.SourceProxy
	}
	if !slices.Contains(r.Sources, source) {
		r.Sources = append(r.Sources, source)
		slices.Sort(r.Sources)
	}
	if s.Port > 0 && s.Port < 65536 && !slices.Contains(r.Ports, s.Port) && len(r.Ports) < maxPorts {
		r.Ports = append(r.Ports, s.Port)
		slices.Sort(r.Ports)
	}
	if !s.Denied && !s.failed {
		r.Reached = true
	}
	switch {
	case s.failed:
		r.Failed++
		if s.Category != "" {
			r.Category = Truncate(s.Category, 64)
		}
	case s.Proxy && s.Denied:
		// The counter counts the proxy's tunnels and refusals.
		r.Refusal = Truncate(s.Category, 64)
	case s.Proxy:
		r.Category = Truncate(s.Category, 64)
	case s.Denied:
		r.Refused++
	default:
		r.Connections++
		if s.Turn {
			r.ModelTurns++
		}
		if s.Rule != "" {
			r.Rule = Truncate(s.Rule, MaxText)
			if s.ProviderRule {
				r.CredentialRule = r.CredentialRule || s.Credential
				r.ProviderRule = r.ProviderRule || !s.Credential
			}
		}
	}
	return r.addActor(s.Binary, s.PID, s.Denied)
}

// addActor records the program (and its pid, 0 when unknown) that reached
// the row's host, or was refused it (denied). The last binary is the one a
// view shows for the row: the latest whose traffic got through, once one
// did. A refusal does not move a binary up, and one only ever refused a
// host the sandbox reached goes first (the first to go when the list is
// full). It reports whether this actor is the row's displayed actor.
func (r *Row) addActor(binary string, pid int, denied bool) bool {
	selected := false
	if binary != "" {
		bin := Truncate(binary, MaxText)
		switch listed := slices.Contains(r.Binaries, bin); {
		case denied && listed:
		case denied && r.Reached:
			r.Binaries = slices.Insert(r.Binaries, 0, bin)
		default:
			r.Binaries = slices.DeleteFunc(r.Binaries, func(b string) bool { return b == bin })
			r.Binaries = append(r.Binaries, bin)
		}
		if len(r.Binaries) > maxBins {
			r.Binaries = r.Binaries[len(r.Binaries)-maxBins:]
		}
		if r.Binaries[len(r.Binaries)-1] == bin {
			selected = true
		}
	}
	if pid > 0 {
		r.PID = pid
	}
	return selected
}

func (r *Row) lastBinary() string {
	if len(r.Binaries) == 0 {
		return ""
	}
	return r.Binaries[len(r.Binaries)-1]
}

// Shadow is a shadow AI destination a sighting made the table report: the
// first time this session for its provider, and again once the sandbox
// reached it.
type Shadow struct {
	Kind, Provider, Binary string
	Reached                bool
}

// Observe folds s into the table, its host already normalized (lowercase,
// no trailing dot) by the caller: lineage is the actor's when s selects
// it, now the time a request of the proxy without a program is queued
// for pairing (attributeProxied), session the sandbox's session number.
// It returns the shadow AI provider to report, if any.
func (t *Table) Observe(c *catalog.Catalog, s Sighting, harnessName string, session int, lineage []sandboxapi.DestinationProcess, now time.Time) *Shadow {
	r := t.row(c, s.Host, s.At, harnessName)
	if r == nil {
		return nil
	}
	if r.note(s) {
		r.Lineage = lineage
	}
	if s.Proxy && s.Binary == "" {
		r.proxyAt = append(r.proxyAt, proxyRequest{at: now, denied: s.Denied})
		if n := len(r.proxyAt); n > maxProxyRequests {
			r.proxyAt = slices.Delete(r.proxyAt, 0, n-maxProxyRequests)
		}
	}
	t.Dirty = true
	kind, provider, _ := r.classify(harnessName)
	level := shadowRefused
	if !s.Denied {
		level = shadowReached
	}
	if !sandboxapi.ShadowAIKind(kind) {
		return nil
	}
	if t.shadowSession != session {
		t.shadowSession, t.shadow = session, map[string]int{}
	}
	key := r.shadowKey()
	if t.shadow[key] >= level {
		return nil
	}
	t.shadow[key] = level
	return &Shadow{Kind: kind, Provider: provider, Binary: r.lastBinary(), Reached: level == shadowReached}
}

// Failed counts a tunnel or request to host (normalized) the egress proxy
// allowed and could not complete upstream, giving a host that never
// answered its row. It reports whether that is the host's first failure
// since the daemon started, which the backend shows on the feed.
func (t *Table) Failed(c *catalog.Catalog, host string, port int, at time.Time, category, harnessName string) bool {
	r := t.row(c, host, at, harnessName)
	if r == nil {
		return false
	}
	r.note(Sighting{Host: host, Port: port, At: at, Proxy: true, failed: true, Category: category})
	t.Dirty = true
	first := !r.failNoticed
	r.failNoticed = true
	return first
}

// Inference counts a model call of provider and model the backend's
// inference route reported.
func (t *Table) Inference(provider, model string, failed bool, at time.Time) {
	provider, model = Truncate(provider, MaxText), Truncate(model, MaxText)
	key := provider + "\x00" + model
	u := t.models[key]
	if u == nil {
		if len(t.models) >= maxModels {
			return
		}
		u = &sandboxapi.ModelUse{Provider: provider, Model: model}
		t.models[key] = u
	}
	u.Calls++
	if failed {
		u.Failed++
	}
	if at.After(u.LastSeen) {
		u.LastSeen = at
	}
	t.Dirty = true
}

// MergeLive takes the proxy counter's current counts into t: a host the
// counter counted that t lacks gets a row, and a count that went down (the
// counter forgot or evicted it) is kept in the row's Proxy first. A
// harness's own fetch the proxy only refused is no destination.
func (t *Table) MergeLive(c *catalog.Catalog, live map[string]egress.DestinationStats, harnessName string) {
	for host, d := range live {
		if !d.Contacted && HarnessFetchHost(harnessName, host, 0) {
			continue
		}
		r := t.rows[host]
		if r == nil {
			if r = t.row(c, host, d.FirstSeen, harnessName); r == nil {
				continue
			}
			r.Sources = []string{sandboxapi.SourceProxy}
			t.Dirty = true
		}
		now := counts{BytesUp: d.BytesUp, BytesDown: d.BytesDown, Tunnels: d.Tunnels, Blocked: d.Blocked}
		if now.BytesUp < r.live.BytesUp || now.BytesDown < r.live.BytesDown || now.Tunnels < r.live.Tunnels || now.Blocked < r.live.Blocked {
			r.Proxy = r.Proxy.add(r.live)
		}
		r.live = now
		if d.LastSeen.After(r.LastSeen) {
			r.LastSeen = d.LastSeen
		}
	}
}

// Attribute names the program of each proxied request whose pairing window
// is over (attributeProxied), from opens, the backend's records of
// connections to the proxy.
func (t *Table) Attribute(opens []Open, now time.Time) {
	for _, r := range t.rows {
		if r.attributeProxied(opens, now) {
			t.Dirty = true
		}
	}
}

// View is the table's rows (in no order: Rank orders them), its model use
// and how many rows it dropped, after Attribute. llm names the sandbox's
// model provider for its model_provider row.
func (t *Table) View(harnessName, llm string, opens []Open, now time.Time) (rows []sandboxapi.DestinationRow, models []sandboxapi.ModelUse, dropped int) {
	for _, r := range t.rows {
		if r.attributeProxied(opens, now) {
			t.Dirty = true
		}
		rows = append(rows, r.view(harnessName, llm))
	}
	for _, u := range t.models {
		models = append(models, *u)
	}
	return rows, models, t.dropped
}

// Summary is the sandbox's Egress status line summed up from the table:
// the hosts the proxy reached, those either boundary refused at least once
// and the refused requests, the bytes, and the AI destinations.
func (t *Table) Summary(harnessName string) sandboxapi.EgressStats {
	var s sandboxapi.EgressStats
	for _, r := range t.rows {
		total := r.total()
		if total.Tunnels > 0 {
			s.Destinations++
		}
		if total.Blocked > 0 || r.Refused > 0 {
			s.Blocked++
		}
		s.BlockedRequests += int(total.Blocked + r.Refused)
		s.UpstreamFailed += int(r.Failed)
		s.BytesUp += total.BytesUp
		s.BytesDown += total.BytesDown
		switch kind, _, _ := r.classify(harnessName); {
		case kind == sandboxapi.DestinationModelProvider:
			s.ModelProviders++
		case kind == sandboxapi.DestinationHarnessVendor:
			s.HarnessVendor++
		case sandboxapi.ShadowAIKind(kind):
			s.ShadowAI++
		}
	}
	return s
}

// ProxyActor is the program that opened the proxy connection a request
// that came at `at` rode on: the one program the backend's records of
// proxy connections around then name. Records of two programs then leave
// it unknown rather than guessed.
func ProxyActor(opens []Open, at time.Time) (binary string, pid int, lineage []sandboxapi.DestinationProcess, ok bool) {
	for _, o := range opens {
		if o.At.Before(at.Add(-ProxyOpenWindow)) || o.At.After(at.Add(ProxyOpenWindow)) {
			continue
		}
		if o.Relayed {
			return "", 0, nil, false
		}
		switch {
		case binary == "":
			binary, pid, lineage = o.Binary, o.PID, o.Lineage
		case o.Binary != binary:
			return "", 0, nil, false
		case o.PID != pid:
			pid = 0
			lineage = nil
		case !slices.Equal(lineage, o.Lineage):
			lineage = nil
		}
	}
	return binary, pid, lineage, binary != ""
}

// attributeProxied names the program of each of the row's proxied
// requests (ProxyActor) once the window around it is over, so every
// record that could pair with it is in; it reports whether it named one.
// A request it cannot pair is forgotten.
func (r *Row) attributeProxied(opens []Open, now time.Time) bool {
	named := false
	kept := r.proxyAt[:0]
	for _, q := range r.proxyAt {
		if now.Before(q.at.Add(ProxyOpenWindow)) {
			kept = append(kept, q)
			continue
		}
		if bin, pid, lineage, ok := ProxyActor(opens, q.at); ok {
			if OwnHookLineage(lineage) {
				// The one open around a request too short for the process
				// tree can be DefenseClaw's own hook's: the request keeps
				// only the binary (GAP-0404).
				lineage = nil
			}
			if r.addActor(bin, pid, q.denied) {
				r.Lineage = lineage
			}
			named = true
		}
	}
	r.proxyAt = kept
	return named
}

// classify says what the row's host is (see the package comment): its
// kind, and the AI provider and its vendor when it is one.
func (r *Row) classify(harnessName string) (kind, provider, vendor string) {
	switch hit := r.hit; {
	case r.ProviderRule:
		if hit != nil {
			provider, vendor = catalogProviderName(hit), hit.Vendor
		}
		return sandboxapi.DestinationModelProvider, provider, vendor
	case r.CredentialRule:
		if hit != nil {
			provider, vendor = catalogProviderName(hit), hit.Vendor
		}
		return sandboxapi.DestinationCredential, provider, vendor
	case (hit != nil || catalog.InferenceShaped(r.Host)) && HarnessFetchHost(harnessName, r.Host, 0):
		// The harness's own background request to an AI host (OpenCode's
		// model catalog), which an open pack lets through: its vendor's, no
		// shadow AI. A fetch host that is no AI host (Codex's startup tip
		// from raw.githubusercontent.com, which the agent's tools reach
		// too) is what it is, not an AI API (GAP-0319).
		if spec, ok := harness.Get(harnessName); ok {
			provider = spec.DisplayName
		}
		return sandboxapi.DestinationHarnessVendor, provider, ""
	case hit != nil && hit.SupportedConnector != "" && hit.SupportedConnector == harnessName:
		return sandboxapi.DestinationHarnessVendor, hit.DisplayName, hit.Vendor
	case hit != nil:
		return sandboxapi.DestinationOtherAI, catalogProviderName(hit), hit.Vendor
	case catalog.InferenceShaped(r.Host):
		return sandboxapi.DestinationUnknownAI, "", ""
	case !r.contacted() && r.Failed == 0:
		// Only ever refused; a host the policy let through that failed
		// upstream is no block (GAP-0340).
		return sandboxapi.DestinationBlocked, "", ""
	case r.Host == packs.OpenShellHostAlias:
		// A port on this machine the run opened (--host-port, approved) or
		// the policy opens (a local model endpoint): the feed and the ask
		// say "port N on this machine", and so does the kind (GAP-0370).
		return sandboxapi.DestinationThisMachine, "", ""
	case r.Category != "":
		return r.Category, "", ""
	}
	// Reached without the allowlist's say (the open profile lets every
	// host through uncategorised), a host the curated allowlist knows is
	// still what it knows it as: package registry, source hosting
	// (GAP-0198).
	if allow, err := egress.BuiltinAllowlist(); err == nil {
		if hit, ok := allow.Match(r.Host); ok {
			return string(hit.Entry.Category), "", ""
		}
	}
	return sandboxapi.DestinationOther, "", ""
}

// catalogProviderName is how a catalogued AI provider is named: by its
// vendor when the signature is a connector's, whose hosts are the vendor's
// API (api.openai.com is OpenAI's, not the Codex agent's), else by the
// signature's name.
func catalogProviderName(p *catalog.Provider) string {
	if p.SupportedConnector != "" && p.Vendor != "" {
		return p.Vendor
	}
	return p.DisplayName
}

// shadowKey is the provider a shadow AI host is reported under: the
// catalog's signature, else the host.
func (r *Row) shadowKey() string {
	if r.hit != nil && r.hit.ID != "" {
		return r.hit.ID
	}
	return r.Host
}

func isAIKind(kind string) bool {
	return kind == sandboxapi.DestinationModelProvider || kind == sandboxapi.DestinationHarnessVendor || sandboxapi.ShadowAIKind(kind)
}

// Rank orders the view: shadow AI first, then the model APIs, then the
// refused hosts, then the rest.
func Rank(kind string) int {
	switch kind {
	case sandboxapi.DestinationOtherAI, sandboxapi.DestinationUnknownAI:
		return 0
	case sandboxapi.DestinationModelProvider, sandboxapi.DestinationHarnessVendor:
		return 1
	case sandboxapi.DestinationBlocked:
		return 2
	default:
		return 3
	}
}

// view renders a row for the API. Its text is the workload's, so it is made
// safe to print.
func (r *Row) view(harnessName, llm string) sandboxapi.DestinationRow {
	kind, provider, vendor := r.classify(harnessName)
	if kind == sandboxapi.DestinationModelProvider && llm != "" {
		provider = llm
	}
	total := r.total()
	v := sandboxapi.DestinationRow{
		Host: sandboxapi.DisplayText(r.Host), Ports: slices.Clone(r.Ports), Kind: kind, Provider: sandboxapi.DisplayText(provider),
		Vendor: sandboxapi.DisplayText(vendor), Category: firstNonEmpty(r.Category, r.Refusal), Rule: sandboxapi.DisplayText(r.Rule),
		Sources: slices.Clone(r.Sources), Connections: r.Connections, Tunnels: total.Tunnels, Refused: r.Refused, Blocked: total.Blocked,
		Failed: r.Failed, ModelTurns: r.ModelTurns, BytesUp: total.BytesUp, BytesDown: total.BytesDown, PID: r.PID,
		FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, Lineage: slices.Clone(r.Lineage),
	}
	if v.Sources == nil {
		v.Sources = []string{}
	}
	for _, b := range r.Binaries {
		v.Binaries = append(v.Binaries, sandboxapi.DisplayText(b))
	}
	return v
}

// fileV1 is the kept form of a table.
type fileV1 struct {
	Version       int                   `json:"version"`
	Name          string                `json:"name"`
	UpdatedAt     time.Time             `json:"updated_at"`
	Dropped       int                   `json:"dropped,omitempty"`
	ShadowSession int                   `json:"shadow_session,omitempty"`
	Shadow        map[string]int        `json:"shadow,omitempty"`
	Destinations  []Row                 `json:"destinations"`
	Models        []sandboxapi.ModelUse `json:"models,omitempty"`
}

// Marshal is the kept form of sandbox name's table, written at now.
func (t *Table) Marshal(name string, now time.Time) ([]byte, error) {
	file := fileV1{Version: 1, Name: name, UpdatedAt: now.UTC(), Dropped: t.dropped,
		ShadowSession: t.shadowSession, Shadow: t.shadow, Destinations: make([]Row, 0, len(t.rows))}
	for _, r := range t.rows {
		kept := *r
		kept.Proxy, kept.live, kept.hit = r.total(), counts{}, nil
		file.Destinations = append(file.Destinations, kept)
	}
	slices.SortFunc(file.Destinations, func(a, b Row) int { return cmp.Compare(a.Host, b.Host) })
	for _, u := range t.models {
		file.Models = append(file.Models, *u)
	}
	slices.SortFunc(file.Models, func(a, b sandboxapi.ModelUse) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Model, b.Model))
	})
	return json.Marshal(file)
}

// Unmarshal reads sandbox name's kept table, bounded as Observe bounds a
// live one: lineages over maxLineage are dropped and every lineage text is
// cut and made safe to print.
func Unmarshal(data []byte, name string, c *catalog.Catalog, maxLineage int) (*Table, error) {
	var file fileV1
	err := json.Unmarshal(data, &file)
	if err == nil && (file.Version != 1 || file.Name != name) {
		err = errors.New("not this sandbox's destinations")
	}
	if err != nil {
		return nil, err
	}
	t := &Table{rows: map[string]*Row{}, models: map[string]*sandboxapi.ModelUse{}, dropped: file.Dropped,
		shadowSession: file.ShadowSession, shadow: file.Shadow}
	if t.shadow == nil {
		t.shadow = map[string]int{}
	}
	for i := range file.Destinations {
		r := file.Destinations[i]
		host := strings.ToLower(r.Host)
		if host == "" || len(host) > maxHostLen || t.rows[host] != nil || len(t.rows) >= sandboxapi.MaxDestinations {
			continue
		}
		r.Host = host
		if len(r.Lineage) > maxLineage {
			r.Lineage = nil
		}
		for j := range r.Lineage {
			r.Lineage[j].Exe = sandboxapi.DisplayText(Truncate(r.Lineage[j].Exe, MaxText))
			r.Lineage[j].Comm = sandboxapi.DisplayText(Truncate(r.Lineage[j].Comm, MaxText))
		}
		r.lookup(c)
		t.rows[host] = &r
	}
	for _, u := range file.Models {
		if len(t.models) < maxModels {
			use := u
			t.models[use.Provider+"\x00"+use.Model] = &use
		}
	}
	return t, nil
}

// HarnessFetchHost reports host (and port, 0 when unknown) as one of the
// harness's own background requests it does without
// (harness.Spec.DirectFetches). The egress proxy's refusal of one is
// audited (at INFO, decision code audit.SandboxEgressCodeHarnessFetch, which
// keeps it off the alerts) but, like the backend's own, neither shown on
// the feed nor counted as a blocked site, a destination or shadow AI: the
// proxy cannot tell the harness's request from a tool's, so the host
// decides.
func HarnessFetchHost(harnessName, host string, port int) bool {
	spec, ok := harness.Get(harnessName)
	if !ok {
		return false
	}
	host = triage.NormalizeHost(host)
	for _, f := range spec.DirectFetches() {
		if host == triage.NormalizeHost(f.Host) && (port == 0 || port == f.Port) {
			return true
		}
	}
	return false
}

// commLen is the most of a program's name the kernel keeps as its comm
// (TASK_COMM_LEN less the NUL): claude-code-hook.sh reads claude-code-hoo.
const commLen = 15

// OwnHookLineage reports a lineage that runs through one of DefenseClaw's
// own hook scripts (connector.HookScriptFileNames), named by its path or by
// its comm, which the kernel cuts at commLen (GAP-0404).
func OwnHookLineage(lineage []sandboxapi.DestinationProcess) bool {
	scripts := connector.HookScriptFileNames()
	for _, p := range lineage {
		for _, name := range scripts {
			if filepath.Base(p.Exe) == name || p.Comm == name || len(p.Comm) == commLen && strings.HasPrefix(name, p.Comm) {
				return true
			}
		}
	}
	return false
}

// Truncate cuts s to at most n bytes on a rune boundary.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for i := n; i > 0 && i > n-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return s[:n]
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
