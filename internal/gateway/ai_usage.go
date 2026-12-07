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

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/inventory/ideplugins"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// confidencePolicyMaxRequestBytes caps the body of
// /confidence/policy/validate to keep a hostile request from
// pinning the gateway. Matches the loader's per-file limit so the
// server-side validate behaves identically to a local file load.
const confidencePolicyMaxRequestBytes = 64 * 1024

func (a *APIServer) handleAIUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	if discovery == nil {
		body := map[string]any{
			"enabled":                        false,
			"lookup_model_provenance_online": false,
			"summary": map[string]any{
				"result": "disabled",
			},
			"signals": []any{},
		}
		a.addAIUsageIDEPluginCounts(body, nil)
		a.writeJSON(w, http.StatusOK, body)
		return
	}
	report := discovery.Snapshot()
	// Stamp per-component identity / presence on each signal so
	// `defenseclaw agent usage --detail` and any other API
	// consumer can render the same confidence numbers
	// `/api/v1/ai-usage/components` returns -- without a second
	// round-trip and without re-implementing the engine.
	// Snapshot() already returns a clone, so mutating in place is
	// safe and never touches the persistent state file.
	inventory.EnrichSignalsWithComponentConfidence(report.Signals, discovery.ConfidenceParams())
	report = a.sanitizeAIUsageReportForResponse(report)
	body := map[string]any{
		"enabled":                        true,
		"lookup_model_provenance_online": discovery.LookupModelProvenanceOnline(),
		"summary":                        report.Summary,
		"signals":                        report.Signals,
	}
	a.addAIUsageIDEPluginCounts(body, discovery.IDEInventory())
	a.writeJSON(w, http.StatusOK, body)
}

// addAIUsageIDEPluginCounts adds the machine-wide IDE plugin counts to the
// GET /api/v1/ai-usage body. Secure Client keeps the body without them
// (issue #1092).
func (a *APIServer) addAIUsageIDEPluginCounts(body map[string]any, inv *inventory.IDEInventory) {
	if !a.managedAIDOnly() {
		body["ide_plugins"] = inv.Counts()
	}
}

const (
	idePluginsDefaultLimit = 500
	idePluginsMaxLimit     = 1000
)

// ideFamilyNamesProduct lists the IDE families whose name is also a product
// token: a filter on one of these names that product, not its forks (--ide
// vscode is VS Code, not Cursor).
var ideFamilyNamesProduct = map[string]bool{
	ideplugins.FamilyVSCode:  true,
	ideplugins.FamilyVim:     true,
	ideplugins.FamilyZed:     true,
	ideplugins.FamilyEclipse: true,
}

// ideFilterMatches reports whether an IDE filter (a product token or a
// family such as jetbrains) selects a row.
func ideFilterMatches(ide, family, product string) bool {
	if ide == "" || ide == product {
		return true
	}
	return ide == family && !ideFamilyNamesProduct[family]
}

// handleAIUsageIDEPlugins serves GET /api/v1/ai-usage/ide-plugins: the
// last full scan's IDE extensions and plugins, filtered by user (account
// name or id), IDE product or family, and ai_only, a page at a time
// (cursor is the opaque next_cursor of the previous page). counts
// summarizes the filtered rows across all pages; GET /api/v1/ai-usage
// carries the whole-machine counts. Paths appear only as hashes.
func (a *APIServer) handleAIUsageIDEPlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	limit := idePluginsDefaultLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive integer"})
			return
		}
		limit = min(n, idePluginsMaxLimit)
	}
	cursor := strings.TrimSpace(q.Get("cursor"))
	if _, _, ok := splitIDEInventoryCursor(cursor); cursor != "" && !ok {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid cursor"})
		return
	}
	aiOnly := false
	if raw := strings.TrimSpace(q.Get("ai_only")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ai_only must be true or false"})
			return
		}
		aiOnly = v
	}
	user := strings.TrimSpace(q.Get("user"))
	ide := strings.ToLower(strings.TrimSpace(q.Get("ide")))

	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	scope := config.IDEInventoryAll
	if cfg := a.runtimeConfigSnapshot(); cfg != nil {
		scope = cfg.AIDiscovery.EffectiveIDEInventory()
	}
	var inv *inventory.IDEInventory
	if discovery != nil {
		inv = discovery.IDEInventory()
	}
	resp := map[string]any{
		"enabled":       discovery != nil,
		"scope":         scope,
		"total":         0,
		"next_cursor":   "",
		"counts":        (*inventory.IDEInventory)(nil).Counts(),
		"installations": []inventory.IDEInstallation{},
		"plugins":       []inventory.IDEPlugin{},
	}
	if inv == nil {
		resp["reason"] = ideInventoryEmptyReason(discovery != nil, scope)
		a.writeJSON(w, http.StatusOK, resp)
		return
	}
	offset := 0
	if cursor != "" {
		n, generation, _ := splitIDEInventoryCursor(cursor)
		if generation != ideInventoryGeneration(inv) {
			a.writeJSON(w, http.StatusConflict, map[string]string{"error": ideInventoryCursorStale})
			return
		}
		offset = n
	}
	resp["scope"] = inv.Scope
	resp["partial"] = inv.Partial
	resp["scan_id"] = ""
	resp["scanned_at"] = inv.ScannedAt
	plugins := []inventory.IDEPlugin{}
	withPlugin := map[string]bool{}
	account := useridentity.NewAccountFilter(user, adminViewAccountIDs(user)...)
	for _, p := range inv.Plugins {
		if account.Matches(p.UserID, p.UserName) && ideFilterMatches(ide, p.Family, p.Product) && (!aiOnly || p.IsAI) {
			plugins = append(plugins, p)
			withPlugin[p.InstallID] = true
		}
	}
	// ai_only keeps only the installations that hold a selected plugin
	// (GAP-0104); the user and ide filters keep plugin-less installations.
	installs := []inventory.IDEInstallation{}
	for _, inst := range inv.Installations {
		if account.Matches(inst.UserID, inst.UserName) && ideFilterMatches(ide, inst.Family, inst.Product) && (!aiOnly || withPlugin[inst.InstallID]) {
			installs = append(installs, inst)
		}
	}
	total := len(plugins)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	if end < total {
		resp["next_cursor"] = strconv.Itoa(end) + "." + ideInventoryGeneration(inv)
	}
	resp["total"] = total
	resp["counts"] = (&inventory.IDEInventory{Installations: installs, Plugins: plugins}).Counts()
	nameIDERows(plugins[offset:end], installs)
	resp["installations"] = installs
	resp["plugins"] = plugins[offset:end]
	resp["scan_id"] = inv.ScanID
	a.writeJSON(w, http.StatusOK, resp)
}

// ideInventoryCursorStale answers a cursor of an inventory a newer scan
// replaced: its offsets name rows of the old lists.
const ideInventoryCursorStale = "the IDE plugin inventory changed since the previous page (a new scan finished); request the first page again"

// ideInventoryGeneration names the scan an IDE inventory page comes from. A
// next_cursor carries it, so a page is never cut from another scan's lists
// than the page before it (GAP-1125).
func ideInventoryGeneration(inv *inventory.IDEInventory) string {
	sum := sha256.Sum256([]byte(inv.ScanID + "\x00" + inv.ScannedAt.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:6])
}

// splitIDEInventoryCursor parses a next_cursor: "<offset>.<generation>".
func splitIDEInventoryCursor(raw string) (offset int, generation string, ok bool) {
	head, generation, found := strings.Cut(raw, ".")
	n, err := strconv.Atoi(head)
	if !found || err != nil || n < 0 || len(generation) != 12 {
		return 0, "", false
	}
	if _, err := hex.DecodeString(generation); err != nil {
		return 0, "", false
	}
	return n, generation, true
}

// ideInventoryEmptyReason says why an IDE plugin answer has no inventory and
// what turns it on. A standalone managed computer has no per-user CLI, so its
// hint is the administrator config key (GAP-0611). A Secure Client gateway
// does not mount this route (GAP-0143), so the managed case is the standalone
// profile.
func ideInventoryEmptyReason(enabled bool, scope string) string {
	switch {
	case !enabled && standaloneEnterpriseActive.Load():
		return "AI discovery is off on this computer; an administrator sets ai_discovery.enabled: true in the managed DefenseClaw config to collect the IDE plugin inventory"
	case !enabled:
		return "AI discovery is off; turn it on with: defenseclaw agent discovery enable"
	case scope == config.IDEInventoryOff:
		return "the IDE plugin inventory is turned off (ai_discovery.ide_inventory: off)"
	default:
		return "the first full AI discovery scan has not finished yet"
	}
}

func (a *APIServer) handleAIUsageScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// The scan takes no input, but a client may send one ("{}"). Read the
	// bounded body: a connection closed with unread bytes is reset on
	// Windows, and the client then loses the answer.
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "cannot read request body", http.StatusBadRequest)
		}
		return
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	if discovery == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ai discovery disabled"})
		return
	}
	report, err := discovery.ScanNow(r.Context())
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// Same enrichment as the GET path (see handleAIUsage above):
	// keep the wire shape identical between cached / refresh.
	inventory.EnrichSignalsWithComponentConfidence(report.Signals, discovery.ConfidenceParams())
	report = a.sanitizeAIUsageReportForResponse(report)
	a.writeJSON(w, http.StatusOK, map[string]any{
		"enabled":                        true,
		"lookup_model_provenance_online": discovery.LookupModelProvenanceOnline(),
		"summary":                        report.Summary,
		"signals":                        report.Signals,
	})
}

// rescanAIDiscovery runs an AI discovery scan off the caller's goroutine,
// as `agent usage --refresh` does: a deleted sandbox's discovery record is
// gone, and its signals should not read as seen until the next scheduled
// scan (GAP-0184). It does nothing while AI discovery is off.
func (a *APIServer) rescanAIDiscovery() {
	go func() {
		discovery, release := a.leaseAIDiscovery()
		defer release()
		if discovery == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), aiDiscoveryRescanTimeout)
		defer cancel()
		_, _ = discovery.ScanNow(ctx)
	}()
}

// aiDiscoveryRescanTimeout bounds rescanAIDiscovery's scan.
const aiDiscoveryRescanTimeout = 5 * time.Minute

func (a *APIServer) sanitizeAIUsageReportForResponse(report inventory.AIDiscoveryReport) inventory.AIDiscoveryReport {
	if a == nil {
		return report
	}
	inventory.SanitizeEvidenceForWire(report.Signals)
	return report
}

// componentRollup is one row of the deduped component view returned
// by GET /api/v1/ai-usage/components. Operators use this to answer
// "do I have openai==1.45.0 anywhere?" and "is openai actively in
// use?" without scanning the raw signals slice themselves.
type componentRollup struct {
	Ecosystem       string                       `json:"ecosystem"`
	Name            string                       `json:"name"`
	Framework       string                       `json:"framework,omitempty"`
	Vendor          string                       `json:"vendor,omitempty"`
	Versions        []string                     `json:"versions,omitempty"`       // distinct versions seen across installs
	InstallCount    int                          `json:"install_count"`            // number of underlying signals
	WorkspaceCount  int                          `json:"workspace_count"`          // distinct workspace_hash values
	Detectors       []string                     `json:"detectors,omitempty"`      // distinct detector ids contributing to this row
	Locations       []componentLocation          `json:"locations,omitempty"`      // one entry per evidence row
	IdentityScore   float64                      `json:"identity_score,omitempty"` // 0..1, two-axis Bayesian engine output
	IdentityBand    string                       `json:"identity_band,omitempty"`  // very_high|high|medium|low|very_low
	PresenceScore   float64                      `json:"presence_score,omitempty"` // 0..1
	PresenceBand    string                       `json:"presence_band,omitempty"`
	IdentityFactors []inventory.ConfidenceFactor `json:"identity_factors,omitempty"` // per-evidence breakdown for /show + explain
	PresenceFactors []inventory.ConfidenceFactor `json:"presence_factors,omitempty"`
	LastSeen        string                       `json:"last_seen,omitempty"`
	LastActiveAt    string                       `json:"last_active_at,omitempty"`
}

// componentLocation is one scrubbed row in the per-component locations view.
type componentLocation struct {
	Detector      string  `json:"detector"`
	State         string  `json:"state,omitempty"`
	Basename      string  `json:"basename,omitempty"`
	PathHash      string  `json:"path_hash,omitempty"`
	WorkspaceHash string  `json:"workspace_hash,omitempty"`
	Quality       float64 `json:"quality,omitempty"`
	MatchKind     string  `json:"match_kind,omitempty"`
	LastSeen      string  `json:"last_seen,omitempty"`
}

// handleAIUsageComponents returns the deduped component view of the
// most recent AI discovery snapshot. Confidence scores are computed
// inline from the in-memory snapshot using the same engine the SQL
// store uses, so the API and the persisted history agree.
func (a *APIServer) handleAIUsageComponents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	if discovery == nil {
		a.writeJSON(w, http.StatusOK, map[string]any{
			"enabled":    false,
			"components": []any{},
		})
		return
	}
	report := discovery.Snapshot()
	params := discovery.ConfidenceParams()
	rolled := rollupComponents(report.Signals, params)
	a.writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"scan_id":        report.Summary.ScanID,
		"scanned_at":     report.Summary.ScannedAt,
		"components":     rolled,
		"policy_version": params.Policy.Version,
	})
}

// handleAIUsageComponentLocations serves the per-component locations
// detail at GET /api/v1/ai-usage/components/{ecosystem}/{name}/locations.
// Reads from the SQLite history store so locations from previous
// scans on the same host stay queryable even after a restart.
func (a *APIServer) handleAIUsageComponentLocations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	var store *inventory.InventoryStore
	if discovery != nil {
		store = discovery.InventoryStore()
	}
	if store == nil {
		a.writeJSON(w, http.StatusOK, map[string]any{
			"enabled":   false,
			"locations": []any{},
		})
		return
	}
	ecosystem, name, ok := parseComponentPath(r.URL.EscapedPath(), "/api/v1/ai-usage/components/", "/locations")
	if !ok {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected /api/v1/ai-usage/components/{ecosystem}/{name}/locations"})
		return
	}
	locs, err := store.ListComponentLocations(r.Context(), ecosystem, name, false)
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{
		"enabled":   true,
		"ecosystem": ecosystem,
		"name":      name,
		"locations": locs,
	})
}

// handleAIUsageComponentHistory returns up to 50 confidence
// snapshots for one component, oldest-first removed, ordered
// most-recent-first, from GET .../components/{ecosystem}/{name}/history.
func (a *APIServer) handleAIUsageComponentHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	var store *inventory.InventoryStore
	if discovery != nil {
		store = discovery.InventoryStore()
	}
	if store == nil {
		a.writeJSON(w, http.StatusOK, map[string]any{
			"enabled": false,
			"history": []any{},
		})
		return
	}
	ecosystem, name, ok := parseComponentPath(r.URL.EscapedPath(), "/api/v1/ai-usage/components/", "/history")
	if !ok {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected /api/v1/ai-usage/components/{ecosystem}/{name}/history"})
		return
	}
	hist, err := store.ComponentHistory(r.Context(), ecosystem, name, 50)
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{
		"enabled":   true,
		"ecosystem": ecosystem,
		"name":      name,
		"history":   hist,
	})
}

// rollupComponents groups signals carrying a `Component` block by
// (ecosystem, name) and aggregates versions, install count, workspace
// count, distinct detectors, evidence locations, and the two-axis
// Bayesian confidence scores. Signals without a Component block are
// skipped (the API caller can hit /api/v1/ai-usage for the full
// signal list including catch-all rows).
//
// `params` is passed straight to ComputeComponentConfidence; when
// the gateway has `aiDiscovery.ConfidenceParams()` it should pass
// that value so this rollup matches what the SQL history shows.
//
// RawPath is intentionally omitted from every API projection even when the
// local forensic store retains it.
func rollupComponents(signals []inventory.AISignal, params inventory.ConfidenceParams) []componentRollup {
	type key struct{ ecosystem, name string }
	bySigKey := map[key][]inventory.AISignal{}
	for _, sig := range signals {
		if sig.Component == nil || sig.Component.Name == "" {
			continue
		}
		if sig.State == inventory.AIStateGone {
			continue
		}
		k := key{
			ecosystem: strings.ToLower(sig.Component.Ecosystem),
			name:      strings.ToLower(sig.Component.Name),
		}
		bySigKey[k] = append(bySigKey[k], sig)
	}
	now := time.Now().UTC()
	out := make([]componentRollup, 0, len(bySigKey))
	for _, group := range bySigKey {
		entry := componentRollup{
			Ecosystem: group[0].Component.Ecosystem,
			Name:      group[0].Component.Name,
		}
		workspaces := map[string]struct{}{}
		versions := map[string]struct{}{}
		detectors := map[string]struct{}{}
		var lastSeen, lastActive time.Time
		for _, sig := range group {
			entry.InstallCount++
			// First-non-empty wins for Framework + Vendor so
			// the rollup doesn't show a blank cell when the
			// arbitrarily-ordered group[0] happens to lack
			// the field that group[1] supplies. Stable
			// across calls because we don't shadow with a
			// later non-empty value once one is set.
			if entry.Framework == "" && sig.Component != nil && sig.Component.Framework != "" {
				entry.Framework = sig.Component.Framework
			}
			if entry.Vendor == "" && sig.Vendor != "" {
				entry.Vendor = sig.Vendor
			}
			if sig.WorkspaceHash != "" {
				workspaces[sig.WorkspaceHash] = struct{}{}
			}
			v := sig.Component.Version
			if v == "" {
				v = sig.Version
			}
			if v != "" {
				versions[v] = struct{}{}
			}
			if sig.Detector != "" {
				detectors[sig.Detector] = struct{}{}
			}
			if !sig.LastSeen.IsZero() && sig.LastSeen.After(lastSeen) {
				lastSeen = sig.LastSeen
			}
			if sig.LastActiveAt != nil && sig.LastActiveAt.After(lastActive) {
				lastActive = *sig.LastActiveAt
			}
			// One location per evidence row -- the renderer
			// shows manifest evidence and process evidence as
			// separate rows so an operator can tell at a glance
			// which inputs contributed.
			for _, ev := range sig.Evidence {
				loc := componentLocation{
					Detector:      sig.Detector,
					State:         sig.State,
					Basename:      ev.Basename,
					PathHash:      ev.PathHash,
					WorkspaceHash: ev.WorkspaceHash,
					Quality:       ev.Quality,
					MatchKind:     ev.MatchKind,
				}
				// Guard zero-time so we don't emit
				// "0001-01-01T00:00:00Z" as the last_seen
				// for a freshly-discovered signal that
				// hasn't been timestamped yet. Mirrors the
				// entry-level guard below.
				if !sig.LastSeen.IsZero() {
					loc.LastSeen = sig.LastSeen.UTC().Format(time.RFC3339)
				}
				entry.Locations = append(entry.Locations, loc)
			}
		}
		entry.WorkspaceCount = len(workspaces)
		vs := make([]string, 0, len(versions))
		for v := range versions {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		entry.Versions = vs
		ds := make([]string, 0, len(detectors))
		for d := range detectors {
			ds = append(ds, d)
		}
		sort.Strings(ds)
		entry.Detectors = ds
		if !lastSeen.IsZero() {
			entry.LastSeen = lastSeen.UTC().Format(time.RFC3339)
		}
		if !lastActive.IsZero() {
			entry.LastActiveAt = lastActive.UTC().Format(time.RFC3339)
		}
		conf := inventory.ComputeComponentConfidence(group, now, params)
		entry.IdentityScore = conf.IdentityScore
		entry.IdentityBand = conf.IdentityBand
		entry.PresenceScore = conf.PresenceScore
		entry.PresenceBand = conf.PresenceBand
		entry.IdentityFactors = conf.IdentityFactors
		entry.PresenceFactors = conf.PresenceFactors
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// componentPathSegmentMax bounds {ecosystem} and {name} so a hostile
// caller can't waste CPU / log-line bytes by sending megabyte-long
// segments. Real ecosystems are short ("npm", "pypi", "go", …) and
// real component names rarely exceed 100 chars; 256 leaves enough
// room for vendor-prefixed names like @org/extra-long-package while
// still capping abuse.
const componentPathSegmentMax = 256

// parseComponentPath extracts {ecosystem} and {name} from a URL of
// the form `<prefix>{ecosystem}/{name}<suffix>`. Returns ok=false
// when the path doesn't match (e.g. missing suffix, empty segments,
// or either segment longer than componentPathSegmentMax bytes).
//
// Callers must pass the *escaped* path (typically `r.URL.EscapedPath()`)
// so that percent-encoded slashes inside a segment survive the split.
// Real-world npm names use a `@scope/pkg` convention where the literal
// `/` MUST be encoded as `%2F` on the wire; using `r.URL.Path` here
// would silently drop `@anthropic-ai/sdk` requests with a 400 because
// Go's net/http decodes `%2F` to `/` before populating URL.Path.
//
// Each segment is `url.PathUnescape`d after splitting so the rest of
// the handler sees the original ecosystem/name pair. Length capping
// runs against the *encoded* form (which is always >= the decoded
// length), keeping the defense-in-depth bound effective without
// having to special-case multi-byte escapes.
//
// Defense-in-depth bound: the SQL store uses parameterized queries
// so SQLi is impossible, but unbounded segments still cost CPU on
// the LOWER() comparison and bloat log lines.
func parseComponentPath(escapedPath, prefix, suffix string) (string, string, bool) {
	if !strings.HasPrefix(escapedPath, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(escapedPath, prefix)
	if !strings.HasSuffix(rest, suffix) {
		return "", "", false
	}
	rest = strings.TrimSuffix(rest, suffix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if len(parts[0]) > componentPathSegmentMax || len(parts[1]) > componentPathSegmentMax {
		return "", "", false
	}
	eco, err := url.PathUnescape(parts[0])
	if err != nil || eco == "" {
		return "", "", false
	}
	name, err := url.PathUnescape(parts[1])
	if err != nil || name == "" {
		return "", "", false
	}
	return eco, name, true
}

// handleAIUsageConfidencePolicy returns the active confidence policy.
// `?source=default` returns the embedded baseline so an operator can
// diff their override; the default `?source=merged` (or omitted)
// returns whatever the engine actually uses, which already includes
// any operator override deep-merged on top of the default.
func (a *APIServer) handleAIUsageConfidencePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	source := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	if source == "" {
		source = "merged"
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	switch source {
	case "merged":
		// Even when AI discovery is disabled we can still surface
		// the embedded default — operators want to inspect the
		// shipping policy before deciding whether to enable
		// discovery at all.
		if discovery == nil {
			policy, err := inventory.LoadDefaultConfidencePolicy()
			if err != nil {
				a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			a.writeJSON(w, http.StatusOK, map[string]any{
				"source":  "default",
				"enabled": false,
				"policy":  policy,
			})
			return
		}
		a.writeJSON(w, http.StatusOK, map[string]any{
			"source":  "merged",
			"enabled": true,
			"policy":  discovery.ConfidenceParams().Policy,
		})
	case "default":
		policy, err := inventory.LoadDefaultConfidencePolicy()
		if err != nil {
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.writeJSON(w, http.StatusOK, map[string]any{
			"source":  "default",
			"enabled": discovery != nil,
			"policy":  policy,
		})
	default:
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source must be one of: merged, default"})
	}
}

// handleAIUsageConfidencePolicyValidate parses a candidate policy
// out of the request body and returns whether it would deep-merge
// cleanly on top of the embedded default. Lets operators dry-run a
// policy file before writing it to the gateway host.
//
// Wire format: JSON envelope `{"yaml": "<raw policy YAML>"}` with
// Content-Type: application/json. The envelope is required because
// apiCSRFProtect (this same router stack, see api.go:apiCSRFProtect)
// rejects every non-OTLP POST that doesn't advertise
// application/json — sending the YAML as the raw body with
// Content-Type: application/x-yaml would be 415'd before we ever
// see it. Wrapping in JSON is a small ergonomic cost that keeps
// the validate endpoint inside the standard CSRF gate.
//
// Always 200 OK; the body's `valid` boolean and `error` string carry
// the result so command pipelines can `jq -e` on it.
func (a *APIServer) handleAIUsageConfidencePolicyValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, confidencePolicyMaxRequestBytes+1))
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body: " + err.Error()})
		return
	}
	if int64(len(body)) > confidencePolicyMaxRequestBytes {
		a.writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"valid": false,
			"error": "request body exceeds policy size limit",
		})
		return
	}
	var envelope struct {
		// `yaml` is the canonical field; `policy` is accepted as
		// an alias because the obvious word for "the YAML policy
		// payload" splits between operators (some test scripts
		// use `policy`, the docs use `yaml`).
		YAML   string `json:"yaml"`
		Policy string `json:"policy"`
	}
	if len(body) == 0 {
		a.writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": "request body must be JSON: {\"yaml\":\"<policy YAML>\"}",
		})
		return
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		a.writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": "request body must be JSON: {\"yaml\":\"<policy YAML>\"}: " + err.Error(),
		})
		return
	}
	yamlText := envelope.YAML
	if yamlText == "" {
		yamlText = envelope.Policy
	}
	policy, err := inventory.LoadConfidencePolicyFromBytes([]byte(yamlText), "request")
	if err != nil {
		a.writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{
		"valid":   true,
		"version": policy.Version,
		"policy":  policy,
	})
}

func (a *APIServer) handleAIUsageDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var report inventory.AIDiscoveryReport
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if cfg := a.runtimeConfigSnapshot(); cfg != nil && cfg.SecureClientIntegration() {
		// Decode the pre-1.0 request shape so Secure Client still rejects
		// ide_inventory as an unknown field.
		var legacy struct {
			Summary inventory.AIDiscoverySummary `json:"summary"`
			Signals []inventory.AISignal         `json:"signals"`
		}
		if err := dec.Decode(&legacy); err != nil {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		report.Summary, report.Signals = legacy.Summary, legacy.Signals
	} else if err := dec.Decode(&report); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	discovery, releaseDiscovery := a.leaseAIDiscovery()
	defer releaseDiscovery()
	if discovery == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ai discovery disabled"})
		return
	}
	// IngestExternalReport forces the source to external, but its fanout
	// otherwise accepts summaries that canonical observability cannot emit.
	summary := report.Summary
	summary.Source = inventory.AISourceExternal
	if !aiDiscoveryV8SummaryValid(summary) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid discovery summary"})
		return
	}
	if err := discovery.IngestExternalReport(r.Context(), &report); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// nameIDERows names the account of each row as agent identities do, so one
// user reads the same in both lists and their TUI tabs (GAP-0278). The rows
// are the handler's copies; the inventory keeps the bare name its telemetry
// carries. A row of an account whose uid another account holds now keeps
// the name it was scanned with (GAP-0947).
func nameIDERows(plugins []inventory.IDEPlugin, installs []inventory.IDEInstallation) {
	name := hostAccountNamer()
	for i := range plugins {
		if n := name(plugins[i].UserID); n != "" && !agentidentity.UIDReassigned(plugins[i].UserID, plugins[i].UserName, n) {
			plugins[i].UserName = n
		}
	}
	for i := range installs {
		if n := name(installs[i].UserID); n != "" && !agentidentity.UIDReassigned(installs[i].UserID, installs[i].UserName, n) {
			installs[i].UserName = n
		}
	}
}
