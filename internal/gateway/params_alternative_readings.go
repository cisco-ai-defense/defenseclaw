// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// A generic tool can carry more than one reader-permitted envelope or two
// spellings of params. The ordinary reading still judges the call as written;
// these bounded alternatives let each path through to the same readings.
// Competing envelope keys are removed only in the alternative's own view.
const paramsAlternativeLimit = 16

func paramsAlternativeArgs(raw json.RawMessage) ([]json.RawMessage, bool) {
	return paramsAlternativeArgsAt(raw, paramsEnvelopeDepth, paramsAlternativeLimit)
}

func paramsAlternativeArgsAt(raw json.RawMessage, depth, remaining int) ([]json.RawMessage, bool) {
	if depth == 0 || remaining == 0 || bytes.IndexByte(raw, '{') < 0 {
		return nil, false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, false
	}
	var keys []string
	for key, value := range object {
		if strings.EqualFold(key, paramsEnvelopeKey) {
			keys = append(keys, key)
			continue
		}
		field, _ := actionfacts.ReadArgumentField(key)
		if field == "nested" || field == "args" && bytes.HasPrefix(bytes.TrimSpace(value), []byte("{")) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, false
	}
	sort.Strings(keys)
	var alternatives []json.RawMessage
	for _, key := range keys {
		if len(alternatives) >= remaining {
			return alternatives, true
		}
		children, cut := paramsAlternativeArgsAt(object[key], depth-1, remaining-len(alternatives))
		if cut {
			return alternatives, true
		}
		if len(children) == 0 {
			if len(keys) == 1 {
				continue
			}
			children = []json.RawMessage{object[key]}
		}
		for _, child := range children {
			if len(alternatives) >= remaining {
				return alternatives, true
			}
			view := make(map[string]json.RawMessage, len(object)-len(keys)+1)
			for member, value := range object {
				if member == key || !paramsAlternativeKey(member, value) {
					view[member] = value
				}
			}
			view[key] = child
			encoded, err := json.Marshal(view)
			if err != nil {
				return alternatives, true
			}
			alternatives = append(alternatives, encoded)
		}
	}
	return alternatives, false
}

func paramsAlternativeKey(key string, value json.RawMessage) bool {
	if strings.EqualFold(key, paramsEnvelopeKey) {
		return true
	}
	field, _ := actionfacts.ReadArgumentField(key)
	return field == "nested" || field == "args" && bytes.HasPrefix(bytes.TrimSpace(value), []byte("{"))
}

// A fragment's read limit or internal parse failure is not the call's.
// Its argv-text unread mark is different: the alternate path really holds
// those words, and the mark is the established finding for an unchecked
// command given as a list.
func paramsAlternativeProven(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(findings, func(finding RuleFinding) bool {
		switch trustedActionFindingKey(finding.RuleID) {
		case trustedActionFindingKey(evaluationLimitRuleID):
			return !partialStateWriteFloor(finding)
		case trustedActionFindingKey(parseFailureRuleID):
			return finding.Title != argvBodyUncheckedTitle
		}
		return false
	})
}
