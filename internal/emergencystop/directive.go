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

// Package emergencystop implements the core DefenseClaw Emergency Stop engine:
// directive validation, strict JSON decoding, precompiled lock-free matching,
// single-file atomic state management, anti-replay floors, and recovery.
// It has zero imports from internal/gateway so every enforcement layer (CLI,
// gateway, guardian, sensor helper, sandbox daemon) can share it directly.
package emergencystop

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

const (
	DirectiveSchema = "emergency-stop-directive-v1"
	StateSchema     = "emergency-stop-state-v1"
	ReceiptSchema   = "emergency-stop-receipt-v1"
	HistorySchema   = "emergency-stop-history-v1"

	// RuleID is the canonical rule/finding identifier emitted by all layers.
	RuleID = "EMERGENCY-STOP"

	// LocalAdminIssuer is the default issuer name for local CLI triggers.
	LocalAdminIssuer = "local-admin"

	// MaxDirectiveBytes bounds a single directive payload (64 KiB).
	MaxDirectiveBytes = 64 * 1024
	// MaxStateBytes bounds state.json (512 KiB).
	MaxStateBytes = 512 * 1024
	// MaxSelectors bounds total selector values across all scope lists.
	MaxSelectors = 256
	// MaxActiveDirectives bounds concurrently active directives in state.json.
	MaxActiveDirectives = 256
	// MaxSeq is 2^53-1 (exact JSON integer across Go/JS/Python).
	MaxSeq uint64 = 1<<53 - 1
	// MaxTTLSeconds caps directive TTL to 7 days.
	MaxTTLSeconds int64 = 7 * 24 * 60 * 60
	// SignedClockSkew allows ±10m skew on signed directive not_after delivery windows.
	SignedClockSkew = 10 * time.Minute
	// MaxReasonBytes bounds reason length.
	MaxReasonBytes = 512
	// MaxCorrelationDirectiveIDs caps directive IDs emitted on telemetry logs.
	MaxCorrelationDirectiveIDs = 8
)

// Action is the directive verb ("engage" or "release").
type Action string

const (
	ActionEngage  Action = "engage"
	ActionRelease Action = "release"
)

// Mode is the cumulative enforcement ladder:
// deny < halt < contain < terminate.
type Mode string

const (
	ModeDeny      Mode = "deny"
	ModeHalt      Mode = "halt"
	ModeContain   Mode = "contain"
	ModeTerminate Mode = "terminate"
)

// Surface / Layer names.
const (
	SurfaceAll      = "*"
	SurfaceHook     = "hook"
	SurfaceProxy    = "proxy"
	SurfaceACP      = "acp"
	SurfaceInspect  = "inspect"
	SurfaceEvaluate = "evaluate"
	SurfaceSandbox  = "sandbox"
	SurfaceProcess  = "process"
	SurfaceKernel   = "kernel"
	SurfaceEgress   = "egress"

	LayerHook       = "hook"
	LayerProxy      = "proxy"
	LayerACP        = "acp"
	LayerInspect    = "inspect"
	LayerEvaluate   = "evaluate"
	LayerSandbox    = "sandbox"
	LayerHookOutage = "hook_outage"
	LayerProcess    = "process"
	LayerKernel     = "kernel"
	LayerEgress     = "egress"
)

var validSurfaces = map[string]bool{
	SurfaceAll:      true,
	SurfaceHook:     true,
	SurfaceProxy:    true,
	SurfaceACP:      true,
	SurfaceInspect:  true,
	SurfaceEvaluate: true,
	SurfaceSandbox:  true,
	SurfaceProcess:  true,
	SurfaceKernel:   true,
	SurfaceEgress:   true,
}

var (
	directiveIDPattern = lazyregexp.New(`^es-[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	issuerPattern      = lazyregexp.New(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	windowsSIDPattern  = lazyregexp.New(`^S-1-[0-9]+(?:-[0-9]+)*$`)
	connectorPattern   = lazyregexp.New(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// ModeRank returns the numeric severity rank of m (0 if unknown).
func ModeRank(m Mode) int {
	switch m {
	case ModeDeny:
		return 1
	case ModeHalt:
		return 2
	case ModeContain:
		return 3
	case ModeTerminate:
		return 4
	default:
		return 0
	}
}

// StricterMode returns whichever of a or b is higher on the ladder.
func StricterMode(a, b Mode) Mode {
	if ModeRank(b) > ModeRank(a) {
		return b
	}
	return a
}

// ValidMode reports whether m is a valid enforcement mode.
func ValidMode(m Mode) bool { return ModeRank(m) > 0 }

// NewDirectiveID generates a unique directive ID ("es-<unixhex>-<randhex>").
func NewDirectiveID(now time.Time) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("es-%x-%s", now.UTC().UnixMilli(), hex.EncodeToString(b[:]))
}

// UserSelector targets one OS user by verified UID, Windows SID, or username.
// Exactly one field must be set.
type UserSelector struct {
	UID  *uint32 `json:"uid,omitempty"`
	SID  string  `json:"sid,omitempty"`
	Name string  `json:"name,omitempty"`
}

// Validate checks that exactly one user identifier is set and well-formed.
func (u UserSelector) Validate() error {
	count := 0
	if u.UID != nil {
		count++
	}
	if strings.TrimSpace(u.SID) != "" {
		count++
	}
	if strings.TrimSpace(u.Name) != "" {
		count++
	}
	if count != 1 {
		return errors.New("user selector must set exactly one of uid, sid, or name")
	}
	if u.SID != "" {
		if !windowsSIDPattern.MatchString(strings.TrimSpace(u.SID)) {
			return fmt.Errorf("invalid Windows SID %q", u.SID)
		}
	}
	if u.Name != "" {
		if len(u.Name) > 256 || hasControlChars(u.Name) {
			return fmt.Errorf("invalid user name %q", u.Name)
		}
	}
	return nil
}

// Scope selects which requests, sandboxes, and processes a directive affects.
// Different dimensions combine with AND; values within a dimension combine with OR.
type Scope struct {
	All        bool           `json:"all,omitempty"`
	Connectors []string       `json:"connectors,omitempty"`
	Users      []UserSelector `json:"users,omitempty"`
	Groups     []string       `json:"groups,omitempty"`
	Profiles   []string       `json:"profiles,omitempty"`
	Sessions   []string       `json:"sessions,omitempty"`
	Sandboxes  []string       `json:"sandboxes,omitempty"`
	Tools      []string       `json:"tools,omitempty"`
	MCPServers []string       `json:"mcp_servers,omitempty"`
	Skills     []string       `json:"skills,omitempty"`
}

// SelectorCount returns the total number of non-global selector values.
func (s Scope) SelectorCount() int {
	return len(s.Connectors) + len(s.Users) + len(s.Groups) + len(s.Profiles) +
		len(s.Sessions) + len(s.Sandboxes) + len(s.Tools) + len(s.MCPServers) + len(s.Skills)
}

// IsEmpty reports whether no global or narrowed scope was specified.
func (s Scope) IsEmpty() bool {
	return !s.All && s.SelectorCount() == 0
}

// Normalize canonicalizes connector aliases and trims whitespace in-place.
func (s *Scope) Normalize() {
	for i, c := range s.Connectors {
		s.Connectors[i] = latch.NormalizeConnector(c)
	}
	for i := range s.Users {
		s.Users[i].SID = strings.TrimSpace(s.Users[i].SID)
		s.Users[i].Name = strings.TrimSpace(s.Users[i].Name)
	}
	trimSlice(s.Groups)
	trimSlice(s.Profiles)
	trimSlice(s.Sessions)
	trimSlice(s.Sandboxes)
	trimSlice(s.Tools)
	trimSlice(s.MCPServers)
	trimSlice(s.Skills)
}

func trimSlice(values []string) {
	for i, v := range values {
		values[i] = strings.TrimSpace(v)
	}
}

// Validate checks scope invariants.
func (s Scope) Validate() error {
	if s.IsEmpty() {
		return errors.New("scope must not be empty (set scope.all=true for a global stop or provide at least one selector)")
	}
	count := s.SelectorCount()
	if s.All && count > 0 {
		return errors.New("scope.all=true cannot be combined with narrower scope selectors")
	}
	if count > MaxSelectors {
		return fmt.Errorf("scope has %d selectors (max %d)", count, MaxSelectors)
	}
	for _, raw := range s.Connectors {
		c := latch.NormalizeConnector(raw)
		if !connectorPattern.MatchString(c) {
			return fmt.Errorf("invalid connector selector %q", raw)
		}
	}
	for i, u := range s.Users {
		if err := u.Validate(); err != nil {
			return fmt.Errorf("scope.users[%d]: %w", i, err)
		}
	}
	for _, list := range []struct {
		name   string
		values []string
	}{
		{"groups", s.Groups},
		{"profiles", s.Profiles},
		{"sessions", s.Sessions},
		{"sandboxes", s.Sandboxes},
		{"tools", s.Tools},
		{"mcp_servers", s.MCPServers},
		{"skills", s.Skills},
	} {
		for _, v := range list.values {
			t := strings.TrimSpace(v)
			if t == "" || len(t) > 256 || hasControlChars(t) {
				return fmt.Errorf("invalid %s selector %q", list.name, v)
			}
		}
	}
	return nil
}

// Directive is the strict wire representation (emergency-stop-directive-v1).
type Directive struct {
	Schema     string   `json:"schema"`
	ID         string   `json:"id"`
	Issuer     string   `json:"issuer"`
	Seq        uint64   `json:"seq"`
	PrevSeq    *uint64  `json:"prev_seq,omitempty"`
	Action     Action   `json:"action"`
	ReleaseIDs []string `json:"release_ids,omitempty"`
	Mode       Mode     `json:"mode,omitempty"`
	Scope      Scope    `json:"scope,omitempty"`
	Surfaces   []string `json:"surfaces,omitempty"`
	TTLSeconds int64    `json:"ttl_seconds,omitempty"`
	NotAfter   string   `json:"not_after,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

// Validate normalizes defaults and checks all directive constraints.
func (d *Directive) Validate() error {
	if d == nil {
		return errors.New("directive is nil")
	}
	if d.Schema != DirectiveSchema {
		return fmt.Errorf("schema must be %q (got %q)", DirectiveSchema, d.Schema)
	}
	if !directiveIDPattern.MatchString(d.ID) {
		return fmt.Errorf("invalid directive id %q (must match es-<token>)", d.ID)
	}
	if !issuerPattern.MatchString(d.Issuer) {
		return fmt.Errorf("invalid issuer %q", d.Issuer)
	}
	if d.Seq == 0 || d.Seq > MaxSeq {
		return fmt.Errorf("seq must be in [1, %d] (got %d)", MaxSeq, d.Seq)
	}
	if d.PrevSeq != nil && *d.PrevSeq >= d.Seq {
		return fmt.Errorf("prev_seq (%d) must be less than seq (%d)", *d.PrevSeq, d.Seq)
	}
	if d.NotAfter != "" {
		if _, err := time.Parse(time.RFC3339, d.NotAfter); err != nil {
			return fmt.Errorf("not_after must be RFC3339: %w", err)
		}
	}
	if len(d.Reason) > MaxReasonBytes || hasControlChars(d.Reason) {
		return fmt.Errorf("reason must be <= %d bytes without control characters", MaxReasonBytes)
	}
	d.Reason = strings.TrimSpace(d.Reason)

	switch d.Action {
	case ActionEngage:
		if len(d.ReleaseIDs) > 0 {
			return errors.New("engage directive cannot set release_ids")
		}
		if d.Mode == "" {
			d.Mode = ModeDeny
		}
		if !ValidMode(d.Mode) {
			return fmt.Errorf("invalid mode %q (want deny, halt, contain, or terminate)", d.Mode)
		}
		d.Scope.Normalize()
		if err := d.Scope.Validate(); err != nil {
			return err
		}
		if len(d.Surfaces) == 0 {
			d.Surfaces = []string{SurfaceAll}
		} else {
			if len(d.Surfaces) > 16 {
				return errors.New("too many surfaces")
			}
			for i, raw := range d.Surfaces {
				s := strings.ToLower(strings.TrimSpace(raw))
				if !validSurfaces[s] {
					return fmt.Errorf("invalid surface %q", raw)
				}
				if s == SurfaceAll && len(d.Surfaces) > 1 {
					return errors.New(`surface "*" cannot be combined with specific surfaces`)
				}
				d.Surfaces[i] = s
			}
		}
		if d.TTLSeconds < 0 || d.TTLSeconds > MaxTTLSeconds {
			return fmt.Errorf("ttl_seconds must be in [0, %d] (got %d)", MaxTTLSeconds, d.TTLSeconds)
		}
		if d.Reason == "" {
			return errors.New("engage directive requires a non-empty reason")
		}
		return nil

	case ActionRelease:
		if d.TTLSeconds != 0 {
			return errors.New("release directive cannot set ttl_seconds")
		}
		if len(d.Surfaces) > 0 {
			return errors.New("release directive cannot set surfaces")
		}
		if d.Mode != "" {
			return errors.New("release directive cannot set mode")
		}
		if d.Scope.SelectorCount() > 0 {
			return errors.New("release directive cannot set narrower scope selectors (use release_ids or scope.all=true)")
		}
		if d.Scope.All && len(d.ReleaseIDs) > 0 {
			return errors.New("release directive cannot set both scope.all=true and release_ids")
		}
		if !d.Scope.All && len(d.ReleaseIDs) == 0 {
			return errors.New("release directive requires either release_ids or scope.all=true")
		}
		if len(d.ReleaseIDs) > MaxSelectors {
			return fmt.Errorf("release_ids has %d entries (max %d)", len(d.ReleaseIDs), MaxSelectors)
		}
		for _, id := range d.ReleaseIDs {
			if !directiveIDPattern.MatchString(id) {
				return fmt.Errorf("invalid release_ids entry %q", id)
			}
		}
		return nil

	default:
		return fmt.Errorf("invalid action %q (want engage or release)", d.Action)
	}
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
