// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/rxprefilter"
)

// A rule's regular expression can match only text that holds one of its
// required literals. Go's regexp runs a full NFA pass over text that has no
// match at all, about 10 ms per rule per MB, so a post-tool scan of a large
// result spent seconds proving that hundreds of rules do not match
// (GAP-1230, GAP-1735, GAP-1217). The rule scan now checks each rule's
// required literals with one substring search first and runs the regexp only
// when one is present. The check is exact in one direction: a text it skips
// cannot match the rule, so no finding changes.

// maxRuleLiteralAlternatives bounds the literal set of an alternation or a
// character class; a part with more alternatives requires nothing.
const maxRuleLiteralAlternatives = 32

// maxRuleLiteralSets bounds how many literal sets a rule checks.
const maxRuleLiteralSets = 8

// maxAlternateLiteralRanks bounds how many sets of each alternative of an
// alternation are used: the text must hold a literal of the strongest set of
// the alternative it matches, and of its next sets too.
const maxAlternateLiteralRanks = 4

// ruleLiteralPlans caches the plan of each rule pattern, keyed by its source
// text. Every generation compile copies the rule regexps, so a key per
// *regexp.Regexp kept every reloaded generation alive (GAP-1933); the source
// keys are bounded by the distinct patterns.
var ruleLiteralPlans sync.Map

// ruleLiteralPlan is what a text must hold for a regexp to match it: for each
// set, one of its case-folded literals. A nil plan requires nothing (the
// regexp always runs); a plan with an empty set matches no text.
type ruleLiteralPlan [][]string

// ruleRequiredLiterals returns the plan of pattern.
func ruleRequiredLiterals(pattern *regexp.Regexp) ruleLiteralPlan {
	if pattern == nil {
		return nil
	}
	source := pattern.String()
	if cached, ok := ruleLiteralPlans.Load(source); ok {
		return cached.(ruleLiteralPlan)
	}
	var plan ruleLiteralPlan
	if parsed, err := syntax.Parse(source, syntax.Perl); err == nil {
		if found, ok := requiredLiteralPlan(parsed.Simplify()); ok {
			plan = strongestLiteralSets(found, maxRuleLiteralSets)
		}
	}
	ruleLiteralPlans.Store(source, plan)
	return plan
}

// requiredLiteralPlan returns literal sets every match of re satisfies: it
// holds one literal of each set.
func requiredLiteralPlan(re *syntax.Regexp) (ruleLiteralPlan, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		literal := foldRuleText(string(re.Rune))
		return ruleLiteralPlan{{literal}}, literal != ""
	case syntax.OpCharClass:
		set, ok := charClassLiterals(re.Rune)
		return ruleLiteralPlan{set}, ok
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiteralPlan(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredLiteralPlan(re.Sub[0])
		}
	case syntax.OpConcat:
		if concatNeverMatches(re) {
			// No text matches (the shipped "a^" placeholder of an
			// expression-only rule): an empty set skips the regexp.
			return ruleLiteralPlan{{}}, true
		}
		var plan ruleLiteralPlan
		for _, sub := range re.Sub {
			if found, ok := requiredLiteralPlan(sub); ok {
				plan = append(plan, found...)
			}
		}
		return plan, plan != nil
	case syntax.OpAlternate:
		// A match is a match of one alternative, and it holds a literal of
		// every set of that alternative. So for each rank k, a literal of the
		// k-th strongest set of whichever alternative matched is required:
		// the clause of rank k is the union of those sets.
		var branches []ruleLiteralPlan
		for _, sub := range re.Sub {
			found, ok := requiredLiteralPlan(sub)
			if !ok {
				return nil, false
			}
			ranked := distinctLiteralSets(strongestLiteralSets(found, maxRuleLiteralSets))
			if len(ranked[0]) == 0 {
				continue // this alternative matches no text
			}
			branches = append(branches, ranked[:min(len(ranked), maxAlternateLiteralRanks)])
		}
		var plan ruleLiteralPlan
		for rank := 0; rank < maxAlternateLiteralRanks; rank++ {
			var union []string
			for _, ranked := range branches {
				if rank >= len(ranked) {
					return plan, plan != nil
				}
				union = append(union, ranked[rank]...)
			}
			if len(union) > maxRuleLiteralAlternatives {
				if rank == 0 {
					return nil, false
				}
				return plan, true
			}
			plan = append(plan, union)
			if len(branches) == 0 {
				break
			}
		}
		return plan, true
	}
	return nil, false
}

// charClassLiterals returns the folded runes of a small character class.
func charClassLiterals(ranges []rune) ([]string, bool) {
	count := 0
	for i := 0; i+1 < len(ranges); i += 2 {
		count += int(ranges[i+1]-ranges[i]) + 1
		if count > maxRuleLiteralAlternatives {
			return nil, false
		}
	}
	seen := make(map[string]bool, count)
	var set []string
	for i := 0; i+1 < len(ranges); i += 2 {
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			literal := string(foldRuleRune(r))
			if !seen[literal] {
				seen[literal] = true
				set = append(set, literal)
			}
		}
	}
	return set, len(set) > 0
}

// strongestLiteralSets keeps at most limit sets of plan, an impossible
// (empty) set first, then the sets whose shortest literal is longest.
func strongestLiteralSets(plan ruleLiteralPlan, limit int) ruleLiteralPlan {
	ranked := append(ruleLiteralPlan(nil), plan...)
	sort.SliceStable(ranked, func(i, j int) bool {
		return literalSetStrength(ranked[i]) > literalSetStrength(ranked[j])
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked
}

// distinctLiteralSets drops a set equal to an earlier one: it adds no clause.
func distinctLiteralSets(plan ruleLiteralPlan) ruleLiteralPlan {
	seen := make(map[string]bool, len(plan))
	out := make(ruleLiteralPlan, 0, len(plan))
	for _, set := range plan {
		key := strings.Join(set, "\x00")
		if !seen[key] {
			seen[key] = true
			out = append(out, set)
		}
	}
	return out
}

func literalSetStrength(set []string) int {
	if len(set) == 0 {
		return 1 << 30
	}
	shortest := -1
	for _, literal := range set {
		if shortest < 0 || len(literal) < shortest {
			shortest = len(literal)
		}
	}
	return shortest
}

// concatNeverMatches reports a concatenation that needs the start of the
// text after it has read a literal, which no text satisfies.
func concatNeverMatches(re *syntax.Regexp) bool {
	consumed := false
	for _, sub := range re.Sub {
		switch sub.Op {
		case syntax.OpLiteral:
			consumed = true
		case syntax.OpBeginText:
			if consumed {
				return true
			}
		}
	}
	return false
}

// foldRuleRune maps a rune to the smallest rune of its case-folding orbit,
// so a case-insensitive literal and every text it matches fold to the same
// string (Kelvin sign K, long s and ASCII letters included).
func foldRuleRune(r rune) rune {
	if r < utf8.RuneSelf {
		if 'a' <= r && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}
	smallest := r
	for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
		if folded < smallest {
			smallest = folded
		}
	}
	return smallest
}

func foldRuleText(text string) string {
	return strings.Map(foldRuleRune, text)
}

// ruleScanText is one text a rule scan reads, folded once on first use. The
// mutex guards the fold and the literal answers: the rules of one scan may
// check the text from several goroutines (scanRuleMatchesInParallel).
type ruleScanText struct {
	text   string
	mu     sync.Mutex
	folded string
	ready  bool
	// memo, for a text of a stream's mid-stream checks (midStreamScanState,
	// GAP-0515): the fold comes from it and view answers the literals.
	memo *midStreamTextMemo
	view *rxprefilter.PresenceView
	// holds is whether the folded text holds each literal searched so far.
	// The rules of a pack share most literals (ssh, .env, curl), and each
	// search reads the whole text: a 1 MiB command was read once per rule
	// literal (rel-1-0-10:GAP-0299).
	holds map[string]bool
	// grams is the trigram index of a large folded text (ruleTrigramMin).
	grams *ruleTrigramIndex
}

// ruleTrigramMin is the folded size from which a text keeps a trigram
// index. A literal that misses a rule pack's large text (the common answer)
// was a search of the whole text per literal: about 16% of the cost of a
// 1 MiB benign command (rel-1-0-10:GAP-0299). Smaller texts search as before.
const ruleTrigramMin = 64 << 10

// ruleTrigramIndex has one bit per hashed byte trigram of a text. A literal
// with a trigram whose bit is clear is not in the text; a set bit proves
// nothing (another trigram may share it), so the text is then searched.
type ruleTrigramIndex [1 << 14]uint64

func ruleTrigramBit(a, b, c byte) uint32 {
	return (uint32(a)<<16 | uint32(b)<<8 | uint32(c)) * 2654435761 >> 12
}

func newRuleTrigramIndex(text string) *ruleTrigramIndex {
	index := new(ruleTrigramIndex)
	for i := 0; i+2 < len(text); i++ {
		bit := ruleTrigramBit(text[i], text[i+1], text[i+2])
		index[bit>>6] |= 1 << (bit & 63)
	}
	return index
}

// misses reports a literal of three bytes or more that the text cannot hold.
func (index *ruleTrigramIndex) misses(literal string) bool {
	for i := 0; i+2 < len(literal); i++ {
		bit := ruleTrigramBit(literal[i], literal[i+1], literal[i+2])
		if index[bit>>6]&(1<<(bit&63)) == 0 {
			return true
		}
	}
	return false
}

// mayMatch reports whether pattern can match the text: false only when the
// text misses every literal of one of the pattern's required sets.
func (t *ruleScanText) mayMatch(pattern *regexp.Regexp) bool {
	plan := ruleRequiredLiterals(pattern)
	if plan == nil {
		return true
	}
	for _, set := range plan {
		found := false
		for _, literal := range set {
			if t.holdsLiteral(literal) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// holdsLiteral reports whether the folded text holds literal, searching the
// text once per distinct literal.
func (t *ruleScanText) holdsLiteral(literal string) bool {
	t.mu.Lock()
	if !t.ready {
		if t.memo != nil {
			t.folded = t.memo.fold.Apply(t.text, foldRuleText, rxprefilter.SplitBeforeASCII)
			t.view = t.memo.lits.View(t.folded)
		} else {
			t.folded = foldRuleText(t.text)
			if len(t.folded) >= ruleTrigramMin {
				t.grams = newRuleTrigramIndex(t.folded)
			}
		}
		t.ready = true
	}
	folded, grams, view := t.folded, t.grams, t.view
	if view == nil && grams == nil && len(folded) < 2048 {
		t.mu.Unlock()
		return strings.Contains(folded, literal)
	}
	held, known := t.holds[literal]
	t.mu.Unlock()
	if known {
		return held
	}
	if view != nil {
		held = view.Contains(literal)
	} else {
		held = (grams == nil || !grams.misses(literal)) && strings.Contains(folded, literal)
	}
	t.mu.Lock()
	if t.holds == nil {
		t.holds = make(map[string]bool)
	}
	t.holds[literal] = held
	t.mu.Unlock()
	return held
}
