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

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

const maxJSONDepth = 8

var strictJSONKeyPattern = lazyregexp.New(`^[a-z0-9_]{1,64}$`)

// DecodeDirective strictly decodes and validates a wire emergency-stop directive.
// It rejects payloads > MaxDirectiveBytes, invalid UTF-8 or UTF-8 BOM, unknown
// fields, duplicate keys, non-lowercase snake_case keys, excessive nesting,
// and trailing tokens.
func DecodeDirective(raw []byte) (*Directive, error) {
	if len(raw) == 0 {
		return nil, errors.New("emergencystop: directive is empty")
	}
	if len(raw) > MaxDirectiveBytes {
		return nil, fmt.Errorf("emergencystop: directive exceeds %d bytes", MaxDirectiveBytes)
	}
	if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
		return nil, errors.New("emergencystop: directive must be UTF-8 JSON without BOM")
	}
	if err := checkStrictJSONKeys(raw, true); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d Directive
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("emergencystop: decode directive: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("emergencystop: trailing data after directive object")
	}
	if err := d.Validate(); err != nil {
		return nil, fmt.Errorf("emergencystop: %w", err)
	}
	return &d, nil
}

type jsonFrame struct {
	object  bool
	keys    map[string]bool
	wantKey bool
	// freeMapKeys permits issuer-map keys (e.g. floors in state.json) that may
	// contain '-' or '.' in addition to lowercase snake_case.
	freeMapKeys bool
}

// checkStrictJSONKeys rejects non-object roots, nesting deeper than maxJSONDepth,
// duplicate keys, and keys outside strict snake_case (or issuer pattern for floors).
func checkStrictJSONKeys(raw []byte, strictAllKeys bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var stack []*jsonFrame
	var lastKey string
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("emergencystop: invalid JSON: %w", err)
		}
		if len(stack) == 0 && tok != json.Delim('{') {
			return errors.New("emergencystop: JSON root must be an object")
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
			if tok == json.Delim('}') {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return errors.New("emergencystop: expected JSON object key")
			}
			frame := stack[n-1]
			if frame.freeMapKeys {
				if !issuerPattern.MatchString(key) {
					return fmt.Errorf("emergencystop: invalid map key %q", key)
				}
			} else if !strictJSONKeyPattern.MatchString(key) {
				return fmt.Errorf("emergencystop: invalid key %q (must be lowercase snake_case)", key)
			}
			if frame.keys[key] {
				return fmt.Errorf("emergencystop: duplicate key %q", key)
			}
			frame.keys[key] = true
			frame.wantKey = false
			lastKey = key
			continue
		}
		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{':
				if len(stack) >= maxJSONDepth {
					return errors.New("emergencystop: JSON nesting exceeds limit")
				}
				free := !strictAllKeys && len(stack) == 1 && lastKey == "floors"
				stack = append(stack, &jsonFrame{
					object:      true,
					keys:        make(map[string]bool),
					wantKey:     true,
					freeMapKeys: free,
				})
				lastKey = ""
			case '[':
				if len(stack) >= maxJSONDepth {
					return errors.New("emergencystop: JSON nesting exceeds limit")
				}
				stack = append(stack, &jsonFrame{object: false})
				lastKey = ""
			case ']', '}':
				if len(stack) == 0 {
					return errors.New("emergencystop: unbalanced JSON delimiter")
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		default:
			valueDone()
		}
	}
}
