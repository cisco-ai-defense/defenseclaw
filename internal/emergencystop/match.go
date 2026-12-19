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

package emergencystop

import (
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// RequestContext holds the facts evaluated against a precompiled Snapshot.
type RequestContext struct {
	Surface           string
	Connector         string
	UID               *uint32
	SID               string
	Username          string
	Principal         string
	UPN               string
	UnverifiedUser    bool
	Groups            []string
	GroupsUnresolved  bool
	Profile           string
	ProfileUnresolved bool
	SessionID         string
	SandboxID         string
	Tools             []string
	MCPServers        []string
	Skills            []string
	ToolCallUnparsed  bool
}

// Decision is the result of evaluating RequestContext against a Snapshot.
type Decision struct {
	Matched      bool
	Invalid      bool
	Mode         Mode
	Epoch        uint64
	DirectiveID  string
	DirectiveIDs []string
	Reason       string
}

type compiledDirective struct {
	raw           ActiveDirective
	allSurfaces   bool
	surfaces      map[string]struct{}
	connectors    map[string]struct{}
	uids          map[uint32]struct{}
	sids          map[string]struct{} // lowercase
	usernames     map[string]struct{} // lowercase
	hasUsers      bool
	groups        map[string]struct{} // lowercase
	profiles      map[string]struct{} // lowercase
	sessions      map[string]struct{}
	sandboxes     map[string]struct{}
	tools         map[string]struct{} // lowercase
	mcpServers    map[string]struct{} // lowercase
	skills        map[string]struct{} // lowercase
	expiresAtUnix int64
}

// Snapshot is an immutable, precompiled view of the active Emergency Stop state.
// A nil *Snapshot represents the disengaged state and costs zero allocations.
type Snapshot struct {
	Epoch         uint64
	Invalid       bool
	InvalidReason string
	Floors        map[string]uint64
	directives    []compiledDirective
}

// InvalidSnapshot returns a fail-closed snapshot that globally denies all surfaces.
func InvalidSnapshot(epoch uint64, reason string) *Snapshot {
	if strings.TrimSpace(reason) == "" {
		reason = "emergency-stop state is unreadable or inconsistent"
	}
	return &Snapshot{
		Epoch:         epoch,
		Invalid:       true,
		InvalidReason: reason,
	}
}

// CompileSnapshot builds an immutable Snapshot from state. Returns nil when
// state has no active directives (zero-cost disengaged fast path).
func CompileSnapshot(state *State) *Snapshot {
	if state == nil || len(state.ActiveDirectives) == 0 {
		return nil
	}
	floors := make(map[string]uint64, len(state.Floors))
	for k, v := range state.Floors {
		floors[k] = v
	}
	compiled := make([]compiledDirective, 0, len(state.ActiveDirectives))
	for _, ad := range state.ActiveDirectives {
		compiled = append(compiled, compileDirective(ad))
	}
	return &Snapshot{
		Epoch:      state.Epoch,
		Floors:     floors,
		directives: compiled,
	}
}

func compileDirective(ad ActiveDirective) compiledDirective {
	cd := compiledDirective{
		raw:           ad,
		expiresAtUnix: ad.ExpiresAtUnix,
	}
	if len(ad.Directive.Surfaces) == 0 {
		cd.allSurfaces = true
	} else {
		cd.surfaces = make(map[string]struct{}, len(ad.Directive.Surfaces))
		for _, s := range ad.Directive.Surfaces {
			s = strings.ToLower(strings.TrimSpace(s))
			if s == SurfaceAll {
				cd.allSurfaces = true
				break
			}
			cd.surfaces[s] = struct{}{}
		}
	}
	if len(ad.Directive.Scope.Connectors) > 0 {
		cd.connectors = make(map[string]struct{}, len(ad.Directive.Scope.Connectors))
		for _, c := range ad.Directive.Scope.Connectors {
			cd.connectors[latch.NormalizeConnector(c)] = struct{}{}
		}
	}
	if len(ad.Directive.Scope.Users) > 0 {
		cd.hasUsers = true
		for _, u := range ad.Directive.Scope.Users {
			if u.UID != nil {
				if cd.uids == nil {
					cd.uids = make(map[uint32]struct{})
				}
				cd.uids[*u.UID] = struct{}{}
			}
			if u.SID != "" {
				if cd.sids == nil {
					cd.sids = make(map[string]struct{})
				}
				cd.sids[strings.ToLower(strings.TrimSpace(u.SID))] = struct{}{}
			}
			if u.Name != "" {
				if cd.usernames == nil {
					cd.usernames = make(map[string]struct{})
				}
				cd.usernames[strings.ToLower(strings.TrimSpace(u.Name))] = struct{}{}
			}
		}
	}
	cd.groups = lowerSet(ad.Directive.Scope.Groups)
	cd.profiles = lowerSet(ad.Directive.Scope.Profiles)
	cd.sessions = exactSet(ad.Directive.Scope.Sessions)
	cd.sandboxes = exactSet(ad.Directive.Scope.Sandboxes)
	cd.tools = lowerSet(ad.Directive.Scope.Tools)
	cd.mcpServers = lowerSet(ad.Directive.Scope.MCPServers)
	cd.skills = lowerSet(ad.Directive.Scope.Skills)
	return cd
}

func lowerSet(values []string) map[string]struct{} {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[strings.ToLower(strings.TrimSpace(v))] = struct{}{}
	}
	return out
}

func exactSet(values []string) map[string]struct{} {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[strings.TrimSpace(v)] = struct{}{}
	}
	return out
}

// Evaluate checks req against s at time now. A nil snapshot returns an empty
// Decision with zero allocations.
func (s *Snapshot) Evaluate(req RequestContext, now time.Time) Decision {
	if s == nil {
		return Decision{}
	}
	if s.Invalid {
		return Decision{
			Matched:      true,
			Invalid:      true,
			Mode:         ModeDeny,
			Epoch:        s.Epoch,
			DirectiveID:  "state-invalid",
			DirectiveIDs: []string{"state-invalid"},
			Reason:       "EMERGENCY_STOP_STATE_INVALID: " + s.InvalidReason,
		}
	}
	nowUnix := now.Unix()
	surface := strings.ToLower(strings.TrimSpace(req.Surface))
	connector := latch.NormalizeConnector(req.Connector)

	var out Decision
	for i := range s.directives {
		cd := &s.directives[i]
		if cd.expiresAtUnix > 0 && nowUnix >= cd.expiresAtUnix {
			continue
		}
		if !cd.matchesSurface(surface) {
			continue
		}
		if !cd.matchesScope(req, connector) {
			continue
		}
		if !out.Matched {
			out.Matched = true
			out.Epoch = s.Epoch
			out.Mode = cd.raw.Directive.Mode
			out.DirectiveID = cd.raw.Directive.ID
			out.Reason = cd.raw.Directive.Reason
		} else if ModeRank(cd.raw.Directive.Mode) > ModeRank(out.Mode) {
			out.Mode = cd.raw.Directive.Mode
			out.DirectiveID = cd.raw.Directive.ID
			out.Reason = cd.raw.Directive.Reason
		}
		if len(out.DirectiveIDs) < MaxCorrelationDirectiveIDs {
			out.DirectiveIDs = append(out.DirectiveIDs, cd.raw.Directive.ID)
		}
	}
	return out
}

func (cd *compiledDirective) matchesSurface(surface string) bool {
	if cd.allSurfaces || surface == "" {
		return true
	}
	_, ok := cd.surfaces[surface]
	return ok
}

func (cd *compiledDirective) matchesScope(req RequestContext, normConnector string) bool {
	if cd.raw.Directive.Scope.All {
		return true
	}
	if len(cd.connectors) > 0 {
		if normConnector == "" {
			return false
		}
		if _, ok := cd.connectors[normConnector]; !ok {
			return false
		}
	}
	if cd.hasUsers {
		if !cd.matchesUser(req) {
			return false
		}
	}
	if len(cd.groups) > 0 {
		if !req.GroupsUnresolved && !intersectsLower(cd.groups, req.Groups) {
			return false
		}
	}
	if len(cd.profiles) > 0 {
		if !req.ProfileUnresolved {
			if req.Profile == "" {
				return false
			}
			if _, ok := cd.profiles[strings.ToLower(strings.TrimSpace(req.Profile))]; !ok {
				return false
			}
		}
	}
	if len(cd.sessions) > 0 {
		if _, ok := cd.sessions[strings.TrimSpace(req.SessionID)]; !ok {
			return false
		}
	}
	if len(cd.sandboxes) > 0 {
		if _, ok := cd.sandboxes[strings.TrimSpace(req.SandboxID)]; !ok {
			return false
		}
	}
	if len(cd.tools) > 0 {
		if !req.ToolCallUnparsed && !intersectsLower(cd.tools, req.Tools) {
			return false
		}
	}
	if len(cd.mcpServers) > 0 {
		if !req.ToolCallUnparsed && !intersectsLower(cd.mcpServers, req.MCPServers) {
			return false
		}
	}
	if len(cd.skills) > 0 {
		if !req.ToolCallUnparsed && !intersectsLower(cd.skills, req.Skills) {
			return false
		}
	}
	return true
}

func (cd *compiledDirective) matchesUser(req RequestContext) bool {
	// Unverified callers (e.g. unauthenticated proxy calls) fail closed on
	// user-scoped emergency stops.
	if req.UnverifiedUser {
		return true
	}
	if req.UID != nil && len(cd.uids) > 0 {
		if _, ok := cd.uids[*req.UID]; ok {
			return true
		}
	}
	if req.SID != "" && len(cd.sids) > 0 {
		if _, ok := cd.sids[strings.ToLower(strings.TrimSpace(req.SID))]; ok {
			return true
		}
	}
	if len(cd.usernames) > 0 {
		candidates := [3]string{req.Username, req.Principal, req.UPN}
		reqHasDomain := false
		for _, raw := range candidates {
			u := strings.ToLower(strings.TrimSpace(raw))
			if u == "" {
				continue
			}
			if _, ok := cd.usernames[u]; ok {
				return true
			}
			// Match bare username selector against DOMAIN\user or user@domain when verified.
			if idx := strings.LastIndexByte(u, '\\'); idx >= 0 && idx+1 < len(u) {
				reqHasDomain = true
				if _, ok := cd.usernames[u[idx+1:]]; ok {
					return true
				}
			}
			if idx := strings.IndexByte(u, '@'); idx > 0 {
				reqHasDomain = true
				if _, ok := cd.usernames[u[:idx]]; ok {
					return true
				}
			}
		}
		// If the verified caller carries only a bare username (no domain on any
		// verified field) and a directive named user@domain or DOMAIN\user
		// without a pinned UID/SID (e.g. a remote signed directive), match the
		// bare portion so directory accounts never fail open.
		if !reqHasDomain && len(cd.uids) == 0 && len(cd.sids) == 0 {
			bare := strings.ToLower(strings.TrimSpace(req.Username))
			if bare != "" {
				for sel := range cd.usernames {
					if idx := strings.LastIndexByte(sel, '\\'); idx >= 0 && sel[idx+1:] == bare {
						return true
					}
					if idx := strings.IndexByte(sel, '@'); idx > 0 && sel[:idx] == bare {
						return true
					}
				}
			}
		}
	}
	return false
}

func intersectsLower(want map[string]struct{}, got []string) bool {
	for _, g := range got {
		if _, ok := want[strings.ToLower(strings.TrimSpace(g))]; ok {
			return true
		}
	}
	return false
}

// ActiveDirectives returns copies of all non-expired directives at time now.
func (s *Snapshot) ActiveDirectives(now time.Time) []ActiveDirective {
	if s == nil || s.Invalid {
		return nil
	}
	nowUnix := now.Unix()
	var out []ActiveDirective
	for i := range s.directives {
		cd := &s.directives[i]
		if cd.expiresAtUnix > 0 && nowUnix >= cd.expiresAtUnix {
			continue
		}
		out = append(out, cd.raw)
	}
	return out
}

// HasActiveAt reports whether s is invalid (fail-closed) or has at least one
// unexpired directive at time now.
func (s *Snapshot) HasActiveAt(now time.Time) bool {
	if s == nil {
		return false
	}
	if s.Invalid {
		return true
	}
	nowUnix := now.Unix()
	for i := range s.directives {
		if s.directives[i].expiresAtUnix == 0 || nowUnix < s.directives[i].expiresAtUnix {
			return true
		}
	}
	return false
}

// NextExpiry returns the earliest future expiry among active directives at now.
func (s *Snapshot) NextExpiry(now time.Time) (time.Time, bool) {
	if s == nil || s.Invalid {
		return time.Time{}, false
	}
	nowUnix := now.Unix()
	var earliest int64
	for i := range s.directives {
		exp := s.directives[i].expiresAtUnix
		if exp > 0 && exp > nowUnix && (earliest == 0 || exp < earliest) {
			earliest = exp
		}
	}
	if earliest == 0 {
		return time.Time{}, false
	}
	return time.Unix(earliest, 0).UTC(), true
}

// StrictestMode returns the highest active mode at time now (or ModeDeny if invalid).
func (s *Snapshot) StrictestMode(now time.Time) (Mode, bool) {
	if s == nil {
		return "", false
	}
	if s.Invalid {
		return ModeDeny, true
	}
	nowUnix := now.Unix()
	var best Mode
	for i := range s.directives {
		cd := &s.directives[i]
		if cd.expiresAtUnix > 0 && nowUnix >= cd.expiresAtUnix {
			continue
		}
		best = StricterMode(best, cd.raw.Directive.Mode)
	}
	return best, best != ""
}

// LatchEntries builds the narrowest zero-PII public latch entries for all
// active directives at time now. Usernames, UIDs, SIDs, groups, profiles,
// sessions, tools, MCP servers, and skills are NEVER emitted into the latch.
func (s *Snapshot) LatchEntries(now time.Time) []latch.Entry {
	if s == nil {
		return nil
	}
	if s.Invalid {
		return []latch.Entry{{ExpiresAtUnix: 0, ScopeKind: latch.ScopeAll}}
	}
	nowUnix := now.Unix()
	var out []latch.Entry
	for i := range s.directives {
		cd := &s.directives[i]
		if cd.expiresAtUnix > 0 && nowUnix >= cd.expiresAtUnix {
			continue
		}
		// Only directives that cover hook/acp/all outage surfaces publish to the outage latch.
		if !cd.matchesSurface(SurfaceHook) && !cd.matchesSurface(SurfaceACP) {
			continue
		}
		switch {
		case cd.raw.Directive.Scope.All:
			out = append(out, latch.Entry{
				ExpiresAtUnix: cd.expiresAtUnix,
				ScopeKind:     latch.ScopeAll,
			})
		case len(cd.connectors) > 0:
			conns := make([]string, 0, len(cd.connectors))
			for c := range cd.connectors {
				conns = append(conns, c)
			}
			sort.Strings(conns)
			out = append(out, latch.Entry{
				ExpiresAtUnix: cd.expiresAtUnix,
				ScopeKind:     latch.ScopeConnectors,
				Connectors:    conns,
			})
		default:
			out = append(out, latch.Entry{
				ExpiresAtUnix: cd.expiresAtUnix,
				ScopeKind:     latch.ScopeScoped,
			})
		}
	}
	return out
}
