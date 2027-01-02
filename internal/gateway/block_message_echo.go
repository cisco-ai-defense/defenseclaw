// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/rxprefilter"
)

// operatorText is the configured block message a reply or tool result repeats,
// "" when it repeats none. The rules and the LLM judges read such a text as it
// was sent. Only a match that lies wholly inside a copy is passed over: it is
// the operator's own text, and a contact address in it raised a PII alert on
// every block that was reported back (GAP-0400).
type operatorText string

// minEchoedBlockMessageLen keeps a very short block message from standing for
// ordinary words of the scanned text.
const minEchoedBlockMessageLen = 16

// echoedBlockMessage is connector's block message when content holds a copy.
func echoedBlockMessage(cfg *config.Config, connector, content string) operatorText {
	if cfg == nil {
		return ""
	}
	message := strings.TrimSpace(cfg.EffectiveBlockMessageForConnector(connector))
	if len(message) < minEchoedBlockMessageLen || !strings.Contains(content, message) {
		return ""
	}
	return operatorText(message)
}

// cutFrom is content with each copy of m replaced by a space, as Cisco AI
// Defense is sent it. Its answer names no place in the text, so a finding on
// the operator's own contact could not be told from one beside it.
func (m operatorText) cutFrom(content string) string {
	if m == "" {
		return content
	}
	return strings.ReplaceAll(content, string(m), " ")
}

// as is m in the view of the text that view returns.
func (m operatorText) as(view func(string) string) operatorText {
	if m == "" {
		return m
	}
	return operatorText(view(string(m)))
}

// holds reports whether text[start:end] lies wholly inside a copy of m.
func (m operatorText) holds(text string, start, end int) bool {
	if m == "" || end-start > len(m) {
		return false
	}
	return strings.Contains(text[max(0, end-len(m)):min(len(text), start+len(m))], string(m))
}

// ruleMatch is loc, the first accepted match of rule in scan, or the first one
// m does not hold when it holds loc; nil when it holds them all.
func (m operatorText) ruleMatch(rule *PatternRule, scan *rxprefilter.Text, loc []int) []int {
	text := scan.String()
	if loc == nil || !m.holds(text, loc[0], loc[1]) {
		return loc
	}
	return firstAcceptedMatchBy(rule.Pattern, text, textMatches{
		first: func() []int { return scan.FindStringIndex(rule.Pattern) },
		all:   func() [][]int { return scan.FindAllStringIndex(rule.Pattern) },
	}, func(match string, start, end int) bool {
		return !m.holds(text, start, end) && acceptedPatternRuleMatchAt(*rule, text, match, start, end)
	})
}

// withoutPIIEntities drops from a PII judge's answer about strip(content) each
// entity that stands in m and nowhere in content but its copies. It looks in
// the text both as sent and stripped: a strip can change an address, and one
// tied to a line start can match m alone but not a copy inside a line.
func (m operatorText) withoutPIIEntities(data map[string]interface{}, content string, strip func(string) string) {
	if m == "" {
		return
	}
	fold := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }
	bothViews := func(s string) string { return fold(s + "\n" + strip(s)) }
	own, rest := bothViews(string(m)), bothViews(m.cutFrom(content))
	for _, entry := range data {
		category, _ := entry.(map[string]interface{})
		entities, _ := category["entities"].([]interface{})
		if len(entities) == 0 {
			continue
		}
		var kept []interface{}
		for _, entity := range entities {
			value, _ := entity.(string)
			if value = fold(value); value == "" || !strings.Contains(own, value) || strings.Contains(rest, value) {
				kept = append(kept, entity)
			}
		}
		category["entities"] = kept
		if len(kept) == 0 {
			category["detection_result"] = false
		}
	}
}

type judgeOperatorTextKey struct{}

// withJudgeOperatorText gives a judge run the block message its text repeats.
func withJudgeOperatorText(ctx context.Context, m operatorText) context.Context {
	if m == "" {
		return ctx
	}
	return context.WithValue(ctx, judgeOperatorTextKey{}, m)
}

func judgeOperatorText(ctx context.Context) operatorText {
	m, _ := ctx.Value(judgeOperatorTextKey{}).(operatorText)
	return m
}
