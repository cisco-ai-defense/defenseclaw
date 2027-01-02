// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"path"
	"strings"
	"sync"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// MaxCandidateValues bounds how many candidate string values a reassigned local
// variable may hold. Candidate sets are used for alert/correlation only, never
// as a sole blocking proof.
const MaxCandidateValues = 4

// MaxCallTimeBudget bounds total wall-clock parsing time across all bodies
// within a single tool call so four adversarial 64 KiB bodies cannot stack up
// four 1-second timeouts.
const MaxCallTimeBudget = 1500 * time.Millisecond

// ReaderOptions configures a per-call effects.CodeReader.
type ReaderOptions struct {
	// LangEnabled reports whether a canonical language ("python", "javascript",
	// "typescript", "tsx", "ruby", "perl", "powershell") is enabled. Nil means
	// all languages are enabled.
	LangEnabled func(lang string) bool
	// MaxCallBytes overrides the per-call aggregate body byte cap (defaults to
	// MaxCallBytes = 256 KiB).
	MaxCallBytes int
	// MaxCallTime overrides the per-call total wall-clock budget (defaults to
	// MaxCallTimeBudget = 1.5s).
	MaxCallTime time.Duration
}

// NewCodeReader returns a stateful, concurrency-safe effects.CodeReader bounded
// to one tool call's byte and wall-clock budgets.
func NewCodeReader(opts ReaderOptions) effects.CodeReader {
	maxBytes := opts.MaxCallBytes
	if maxBytes <= 0 {
		maxBytes = MaxCallBytes
	}
	maxTime := opts.MaxCallTime
	if maxTime <= 0 {
		maxTime = MaxCallTimeBudget
	}
	var mu sync.Mutex
	var usedBytes int
	var usedTime time.Duration

	return func(src effects.CodeSource) effects.CodeReading {
		lang := NormalizeLanguage(src.Program, src.File)
		if lang == LangUnknown {
			return effects.CodeReading{Stop: effects.CodeStopUnread}
		}
		if opts.LangEnabled != nil && !opts.LangEnabled(lang.String()) {
			return effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopUnread}
		}
		if len(src.Code) > MaxBodyBytes {
			return effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopLimit}
		}

		mu.Lock()
		if usedBytes+len(src.Code) > maxBytes || usedTime >= maxTime {
			mu.Unlock()
			return effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopLimit}
		}
		usedBytes += len(src.Code)
		remaining := maxTime - usedTime
		mu.Unlock()

		start := time.Now()
		reading := readWithTimeout(lang, src, remaining)
		elapsed := time.Since(start)

		mu.Lock()
		usedTime += elapsed
		mu.Unlock()

		return reading
	}
}

// Read parses and extracts operations from a single CodeSource using default
// limits. Prefer NewCodeReader for per-tool-call aggregate budgeting.
func Read(src effects.CodeSource) effects.CodeReading {
	lang := NormalizeLanguage(src.Program, src.File)
	if lang == LangUnknown {
		return effects.CodeReading{Stop: effects.CodeStopUnread}
	}
	return readWithTimeout(lang, src, time.Duration(parseTimeoutMicros)*time.Microsecond)
}

func readWithTimeout(lang Language, src effects.CodeSource, remaining time.Duration) effects.CodeReading {
	return readWithTimeoutDepth(lang, src, remaining, 0)
}

func readWithTimeoutDepth(lang Language, src effects.CodeSource, remaining time.Duration, depth int) effects.CodeReading {
	if remaining <= 0 {
		return effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopLimit}
	}
	timeoutMicros := uint64(remaining.Microseconds())
	if timeoutMicros == 0 {
		timeoutMicros = 1
	}
	if timeoutMicros > parseTimeoutMicros {
		timeoutMicros = parseTimeoutMicros
	}

	switch lang {
	case LangPython:
		return extractPythonDepth(src, timeoutMicros, depth)
	case LangJavaScript, LangTypeScript, LangTSX:
		return extractJSDepth(lang, src, timeoutMicros, depth)
	case LangRuby:
		return extractRubyDepth(src, timeoutMicros, depth)
	case LangPerl:
		return extractPerlDepth(src, timeoutMicros, depth)
	case LangPowerShell:
		return extractPowerShellDepth(src, timeoutMicros, depth)
	case LangPHP, LangLua, LangR, LangAwk:
		return extractMiscInterpDepth(lang, src, timeoutMicros, depth)
	default:
		return effects.CodeReading{Stop: effects.CodeStopUnread}
	}
}

// mapStop translates an internal codeast StopReason to an effects.CodeStop.
func mapStop(s StopReason) effects.CodeStop {
	switch s {
	case StopNone:
		return effects.CodeStopNone
	case StopSyntax:
		return effects.CodeStopSyntax
	case StopLimit, StopTimeout:
		return effects.CodeStopLimit
	case StopEncoding:
		return effects.CodeStopEncoding
	default:
		return effects.CodeStopUnread
	}
}

// nodeText safely slices src for n.
func nodeText(n *gotreesitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	s, e := int(n.StartByte()), int(n.EndByte())
	if s < 0 || e < s || e > len(src) {
		return ""
	}
	return string(src[s:e])
}

// nodeType returns n.Type(lang) safely.
func nodeType(n *gotreesitter.Node, lang *gotreesitter.Language) string {
	if n == nil || lang == nil {
		return ""
	}
	return n.Type(lang)
}

// namedChildren returns only named children of n using n.Children() once
// (avoiding quadratic Node.Child / GotoNextSibling traversal).
func namedChildren(n *gotreesitter.Node) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	raw := n.Children()
	out := make([]*gotreesitter.Node, 0, len(raw))
	for _, c := range raw {
		if c != nil && c.IsNamed() {
			out = append(out, c)
		}
	}
	return out
}

// childByField returns the first child matching fieldName via FieldNameForChild
// or ChildByFieldName.
func childByField(n *gotreesitter.Node, fieldName string, lang *gotreesitter.Language) *gotreesitter.Node {
	if n == nil || lang == nil {
		return nil
	}
	return n.ChildByFieldName(fieldName, lang)
}

// varBinding tracks single-assignment vs reassigned local string variables in a
// lexical scope.
type varBinding struct {
	// single is true when the variable has been assigned exactly once with a
	// known static string value.
	single bool
	// value holds the unique static value when single is true.
	value string
	// candidates holds up to MaxCandidateValues known values when reassigned;
	// overflow is true if more than MaxCandidateValues or an unknown value was
	// assigned.
	candidates []string
	overflow   bool
}

// constScope tracks intraprocedural variable bindings and import/module aliases.
type constScope struct {
	parent  *constScope
	vars    map[string]*varBinding
	aliases map[string]string
}

func newConstScope(parent *constScope) *constScope {
	return &constScope{parent: parent}
}

// setVar records an assignment to name in the current scope. When valOK is
// false, the binding becomes unknown/overflowed so stale constants are never
// reused.
func (s *constScope) setVar(name, val string, valOK bool, cond bool) {
	if name == "" {
		return
	}
	if s.vars == nil {
		s.vars = make(map[string]*varBinding)
	}
	b, exists := s.vars[name]
	if !exists {
		if !valOK {
			s.vars[name] = &varBinding{overflow: true}
			return
		}
		if cond {
			// Assigned only conditionally: record as candidate, not single proved value.
			s.vars[name] = &varBinding{candidates: []string{val}}
			return
		}
		s.vars[name] = &varBinding{single: true, value: val, candidates: []string{val}}
		return
	}
	// Reassignment drops single-assignment certainty.
	b.single = false
	b.value = ""
	if !valOK || b.overflow {
		b.overflow = true
		b.candidates = nil
		return
	}
	for _, existing := range b.candidates {
		if existing == val {
			return
		}
	}
	if len(b.candidates) >= MaxCandidateValues {
		b.overflow = true
		b.candidates = nil
		return
	}
	b.candidates = append(b.candidates, val)
}

// lookupSingle resolves name only when it has a single proved static value in
// the nearest enclosing scope.
func (s *constScope) lookupSingle(name string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.vars == nil {
			continue
		}
		if b, ok := cur.vars[name]; ok {
			if b.single {
				return b.value, true
			}
			return "", false
		}
	}
	return "", false
}

// setAlias records an import/module/member alias (e.g. "sp" -> "subprocess").
func (s *constScope) setAlias(localName, target string) {
	if localName == "" || target == "" {
		return
	}
	if s.aliases == nil {
		s.aliases = make(map[string]string)
	}
	s.aliases[localName] = target
}

// lookupAlias resolves localName in the nearest enclosing scope.
func (s *constScope) lookupAlias(localName string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.aliases == nil {
			continue
		}
		if target, ok := cur.aliases[localName]; ok {
			return target, true
		}
	}
	return "", false
}

// argValue returns the static string value of positional script argument idx
// (0-based into src.Args; e.g. sys.argv[1] corresponds to idx=0 when Args omits
// script name, or callers pass the raw index after matching script argv).
func argWordStatic(args []effects.Word, idx int) (string, bool) {
	if idx < 0 || idx >= len(args) {
		return "", false
	}
	if !args[idx].Static {
		return "", false
	}
	return args[idx].Value, true
}

// joinPosixOrHome joins path segments cleanly while preserving a leading "~/".
func joinPathParts(parts []string) string {
	var cleaned []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "/") {
			cleaned = []string{p}
			continue
		}
		cleaned = append(cleaned, p)
	}
	if len(cleaned) == 0 {
		return ""
	}
	joined := strings.Join(cleaned, "/")
	if strings.HasPrefix(joined, "~/") {
		rest := path.Clean(strings.TrimPrefix(joined, "~/"))
		if rest == "." {
			return "~"
		}
		return "~/" + rest
	}
	if joined == "~" {
		return "~"
	}
	return path.Clean(joined)
}

// expandTilde expands a leading "~" or "~/" using home when home != "".
func expandTilde(p, home string) string {
	if home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return strings.TrimRight(home, `/\`) + "/" + p[2:]
	}
	return p
}

// opDeduper avoids emitting duplicate identical CodeOps or DynamicUses.
type opCollector struct {
	ops     []effects.CodeOp
	dynamic []effects.DynamicUse
	seenDyn map[string]struct{}
}

func (c *opCollector) addOp(op effects.CodeOp) {
	c.ops = append(c.ops, op)
}

func (c *opCollector) addDynamic(kind effects.DynamicKind, primitive string, line int) {
	if c.seenDyn == nil {
		c.seenDyn = make(map[string]struct{})
	}
	key := string(kind) + ":" + primitive
	if _, dup := c.seenDyn[key]; dup {
		return
	}
	c.seenDyn[key] = struct{}{}
	c.dynamic = append(c.dynamic, effects.DynamicUse{
		Kind:      kind,
		Primitive: primitive,
		Line:      line,
	})
}
