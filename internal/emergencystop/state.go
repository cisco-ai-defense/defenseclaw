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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// ActiveDirective is an engaged Directive stored inside state.json together
// with host-clock ingestion and expiry timestamps.
type ActiveDirective struct {
	Directive     Directive `json:"directive"`
	IngestedAt    string    `json:"ingested_at"`
	ExpiresAtUnix int64     `json:"expires_at_unix,omitempty"`
	Actor         string    `json:"actor,omitempty"`
}

// State is the single atomic authoritative state document (state.json).
type State struct {
	Schema           string            `json:"schema"`
	Epoch            uint64            `json:"epoch"`
	Floors           map[string]uint64 `json:"floors"`
	ActiveDirectives []ActiveDirective `json:"active_directives"`
}

// NewEmptyState initializes a blank State with epoch 0 and empty maps/slices.
func NewEmptyState() *State {
	return &State{
		Schema:           StateSchema,
		Epoch:            0,
		Floors:           make(map[string]uint64),
		ActiveDirectives: []ActiveDirective{},
	}
}

// Validate checks State schema and every embedded active directive.
func (s *State) Validate() error {
	if s == nil {
		return errors.New("state is nil")
	}
	if s.Schema != StateSchema {
		return fmt.Errorf("state schema must be %q (got %q)", StateSchema, s.Schema)
	}
	if len(s.ActiveDirectives) > MaxActiveDirectives {
		return fmt.Errorf("state has %d active directives (max %d)", len(s.ActiveDirectives), MaxActiveDirectives)
	}
	if s.Floors == nil {
		s.Floors = make(map[string]uint64)
	}
	for issuer, seq := range s.Floors {
		if !issuerPattern.MatchString(issuer) {
			return fmt.Errorf("state floor has invalid issuer %q", issuer)
		}
		if seq > MaxSeq {
			return fmt.Errorf("state floor for %q exceeds max seq", issuer)
		}
	}
	seenIDs := make(map[string]struct{}, len(s.ActiveDirectives))
	for i := range s.ActiveDirectives {
		ad := &s.ActiveDirectives[i]
		if ad.Directive.Action != ActionEngage {
			return fmt.Errorf("active_directives[%d] action must be engage", i)
		}
		if err := ad.Directive.Validate(); err != nil {
			return fmt.Errorf("active_directives[%d]: %w", i, err)
		}
		if _, dup := seenIDs[ad.Directive.ID]; dup {
			return fmt.Errorf("duplicate active directive id %q", ad.Directive.ID)
		}
		seenIDs[ad.Directive.ID] = struct{}{}
		if ad.ExpiresAtUnix < 0 {
			return fmt.Errorf("active_directives[%d] has negative expires_at_unix", i)
		}
	}
	return nil
}

// DecodeState strictly decodes state.json.
func DecodeState(raw []byte) (*State, error) {
	if len(raw) == 0 {
		return nil, errors.New("emergencystop: state file is empty")
	}
	if len(raw) > MaxStateBytes {
		return nil, fmt.Errorf("emergencystop: state file exceeds %d bytes", MaxStateBytes)
	}
	if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
		return nil, errors.New("emergencystop: state file must be UTF-8 JSON without BOM")
	}
	if err := checkStrictJSONKeys(raw, false); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s State
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("emergencystop: decode state: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("emergencystop: trailing data after state object")
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("emergencystop: %w", err)
	}
	return &s, nil
}

// Receipt records the outcome of the latest committed directive (receipt.json).
type Receipt struct {
	Schema       string            `json:"schema"`
	Epoch        uint64            `json:"epoch"`
	Action       Action            `json:"action"`
	DirectiveID  string            `json:"directive_id"`
	Issuer       string            `json:"issuer"`
	Seq          uint64            `json:"seq"`
	AppliedAt    string            `json:"applied_at"`
	Actor        string            `json:"actor,omitempty"`
	ActiveCount  int               `json:"active_count"`
	ReleasedIDs  []string          `json:"released_ids,omitempty"`
	StateSHA256  string            `json:"state_sha256"`
	LayerResults map[string]string `json:"layer_results,omitempty"`
}

// HistoryEntry is an immutable audit-recovery record archived under history/.
// Decisions never read history/; only forensics and gateway startup recovery
// audit import read it.
type HistoryEntry struct {
	Schema      string    `json:"schema"`
	Epoch       uint64    `json:"epoch"`
	AppliedAt   string    `json:"applied_at"`
	Actor       string    `json:"actor,omitempty"`
	Directive   Directive `json:"directive"`
	ReleasedIDs []string  `json:"released_ids,omitempty"`
	ResetStore  bool      `json:"reset_store,omitempty"`
}
