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

package codeast

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
)

const (
	// codeGuardMaxBodyBytes is the largest source file CodeGuard AST parses
	// (1 MiB). Runtime interpreter extraction keeps MaxBodyBytes (64 KiB).
	codeGuardMaxBodyBytes = 1 << 20

	// CodeGuard parses up to 1 MiB source files (16x MaxBodyBytes), so its
	// work caps scale proportionally while staying strictly bounded.
	codeGuardMaxParseMemoryBytes = 128 << 20
	codeGuardMaxParseIterations  = 3_000_000
	codeGuardMaxParseNodes       = 3_000_000
	codeGuardParseTimeoutMicros  = 2_000_000
)

// CodeGuardASTFinding is one AST-backed CodeGuard finding.
// Kept independent of internal/scanner so packages remain mutually decoupled.
type CodeGuardASTFinding struct {
	RuleID      string
	Line        int    // 1-based line number
	Description string // trimmed source line
}

// CodeGuardASTResult is the outcome of AnalyzeCodeGuard.
// When Handled is false, callers must fall back to line-by-line regex scanning
// across all rules (fail-closed).
type CodeGuardASTResult struct {
	Handled        bool
	ASTBackedRules map[string]bool
	Findings       []CodeGuardASTFinding
}

// AnalyzeCodeGuard runs AST-backed CodeGuard detection for supported source
// extensions. Unsupported extensions, encoding anomalies, syntax errors, and
// resource limit stops return Handled: false so the caller fails closed to
// regex scanning.
func AnalyzeCodeGuard(ext, content string) (res CodeGuardASTResult) {
	defer func() {
		if recover() != nil {
			res = CodeGuardASTResult{}
		}
	}()
	switch strings.ToLower(strings.TrimSpace(ext)) {
	case ".py":
		return analyzeCodeGuardPython(content)
	case ".js", ".mjs", ".cjs", ".jsx":
		return analyzeCodeGuardJS(LangJavaScript, content)
	case ".ts", ".mts", ".cts":
		return analyzeCodeGuardJS(LangTypeScript, content)
	case ".tsx":
		return analyzeCodeGuardJS(LangTSX, content)
	case ".rb":
		return analyzeCodeGuardRuby(content)
	case ".pl", ".pm":
		return analyzeCodeGuardPerl(content)
	default:
		return CodeGuardASTResult{}
	}
}

// codeGuardPreflight validates size and encoding before loading a grammar.
func codeGuardPreflight(src []byte) StopReason {
	if len(src) > codeGuardMaxBodyBytes {
		return StopLimit
	}
	for i := 0; i < len(src); {
		if src[i] < utf8.RuneSelf {
			if src[i] == 0 {
				return StopEncoding
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(src[i:])
		if r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 {
			return StopEncoding
		}
		i += size
	}
	return StopNone
}

// parseForCodeGuard parses src with CodeGuard's 1 MiB budget and requires a
// complete, error-free syntax tree. Any syntax error, MISSING/ERROR node,
// limit, timeout, or parser panic returns a non-empty StopReason (fail-closed).
func parseForCodeGuard(lang Language, src []byte) (tree *gotreesitter.Tree, glang *gotreesitter.Language, stop StopReason) {
	grammar := grammarFor(lang)
	if grammar == nil {
		return nil, nil, StopUnsupported
	}
	if s := codeGuardPreflight(src); s != StopNone {
		return nil, nil, s
	}
	if lang == LangPerl && perlScanWork(src) > maxPerlScanWork {
		return nil, nil, StopLimit
	}
	defer func() {
		if recover() != nil {
			tree, glang, stop = nil, nil, StopInternal
		}
	}()
	g := grammar()
	if g.err != nil || g.lang == nil {
		return nil, nil, StopInternal
	}
	p := gotreesitter.NewParser(g.lang)
	p.SetMemoryBudgetBytes(codeGuardMaxParseMemoryBytes)
	p.SetParseWorkLimits(gotreesitter.ParseWorkLimits{
		IterationLimit: codeGuardMaxParseIterations,
		NodeLimit:      codeGuardMaxParseNodes,
	})
	p.SetTimeoutMicros(codeGuardParseTimeoutMicros)

	t, err := p.Parse(src)
	if err != nil || t == nil {
		return nil, nil, StopInternal
	}
	if s := treeStop(t, src); s != StopNone {
		t.Release()
		return nil, nil, s
	}
	return t, g.lang, StopNone
}

type cgFindingKey struct {
	ruleID string
	line   int
}

type cgCollector struct {
	lines    []string
	seen     map[cgFindingKey]bool
	findings []CodeGuardASTFinding
}

func newCGCollector(content string) *cgCollector {
	return &cgCollector{
		lines: strings.Split(content, "\n"),
		seen:  make(map[cgFindingKey]bool),
	}
}

func (c *cgCollector) add(ruleID string, line int) {
	if line < 1 {
		line = 1
	}
	key := cgFindingKey{ruleID: ruleID, line: line}
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	desc := ""
	if line <= len(c.lines) {
		desc = strings.TrimSpace(c.lines[line-1])
	}
	c.findings = append(c.findings, CodeGuardASTFinding{
		RuleID:      ruleID,
		Line:        line,
		Description: desc,
	})
}

func (c *cgCollector) addNode(ruleID string, n *gotreesitter.Node) {
	if n == nil {
		return
	}
	c.add(ruleID, int(n.StartPoint().Row)+1)
}

func cgCloneRuleSet(rules map[string]bool) map[string]bool {
	out := make(map[string]bool, len(rules))
	for k, v := range rules {
		out[k] = v
	}
	return out
}

// cgField returns the first named child of n with the given field name,
// reading n.Children() once.
func cgField(n *gotreesitter.Node, lang *gotreesitter.Language, field string) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	for i, c := range n.Children() {
		if c != nil && c.IsNamed() && n.FieldNameForChild(i, lang) == field {
			return c
		}
	}
	return nil
}

// cgFields2 returns two named field children of n in a single pass over
// n.Children().
func cgFields2(n *gotreesitter.Node, lang *gotreesitter.Language, f1, f2 string) (*gotreesitter.Node, *gotreesitter.Node) {
	if n == nil {
		return nil, nil
	}
	var c1, c2 *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, lang) {
		case f1:
			c1 = c
		case f2:
			c2 = c
		}
	}
	return c1, c2
}

// cgBinaryParts extracts left, right, and operator text from a binary AST node.
func cgBinaryParts(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (left, right *gotreesitter.Node, op string) {
	if n == nil {
		return nil, nil, ""
	}
	for i, c := range n.Children() {
		if c == nil {
			continue
		}
		switch n.FieldNameForChild(i, lang) {
		case "left":
			left = c
		case "right":
			right = c
		case "operator":
			op = nodeText(c, src)
		}
	}
	return left, right, op
}

// cgHasChildType reports whether n has a direct child with the given node type.
func cgHasChildType(n *gotreesitter.Node, lang *gotreesitter.Language, want string) bool {
	if n == nil {
		return false
	}
	for _, c := range n.Children() {
		if c != nil && nodeType(c, lang) == want {
			return true
		}
	}
	return false
}

// cgUnwrapParens strips plain parenthesized_expression wrappers only.
func cgUnwrapParens(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for n != nil && nodeType(n, lang) == "parenthesized_expression" {
		named := namedChildren(n)
		if len(named) != 1 {
			break
		}
		n = named[0]
	}
	return n
}

// cgConcatHasDynamicString iteratively checks whether a binary concatenation
// tree mixes at least one static string literal with at least one non-literal.
func cgConcatHasDynamicString(
	root *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	binTyp, opWant string,
	unwrap func(*gotreesitter.Node) *gotreesitter.Node,
	isStatic func(*gotreesitter.Node) bool,
) bool {
	hasStr, hasDyn := false, false
	stack := []*gotreesitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if unwrap != nil {
			n = unwrap(n)
		}
		if n == nil {
			continue
		}
		if nodeType(n, lang) == binTyp {
			left, right, op := cgBinaryParts(n, lang, src)
			if op == opWant {
				stack = append(stack, right, left)
				continue
			}
		}
		if isStatic(n) {
			hasStr = true
		} else {
			hasDyn = true
		}
		if hasStr && hasDyn {
			return true
		}
	}
	return hasStr && hasDyn
}

func cgIsWeakHashName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "md5", "sha1", "sha-1":
		return true
	}
	return false
}

// cgHasPathTraversal reports whether decoded string content contains a parent
// directory traversal segment ("../" or "..\"). Decoded prose ellipses such as
// "Loading...\n" decode the escape to LF and do not contain a path separator.
func cgHasPathTraversal(decoded string) bool {
	return strings.Contains(decoded, "../") || strings.Contains(decoded, `..\`)
}

// cgIsPathDotDotArg reports whether a decoded path-join argument traverses up
// a directory (bare "..", contains "../" or "..\", or ends with "/.." or "\..").
func cgIsPathDotDotArg(decoded string) bool {
	return decoded == ".." ||
		cgHasPathTraversal(decoded) ||
		strings.HasSuffix(decoded, "/..") ||
		strings.HasSuffix(decoded, `\..`)
}

// cgUnescapeBody decodes common string escape sequences in body (without outer
// quotes). When keepUnknownBackslash is true (Python/Ruby/Perl), unrecognized
// escapes like "\p" keep the backslash; when false (JS/TS), "\p" decodes to "p".
func cgUnescapeBody(body string, keepUnknownBackslash bool) string {
	if !strings.ContainsRune(body, '\\') {
		return body
	}
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' || i+1 >= len(body) {
			b.WriteByte(body[i])
			continue
		}
		next := body[i+1]
		switch next {
		case '\\', '\'', '"', '`':
			b.WriteByte(next)
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'v':
			b.WriteByte('\v')
			i++
		case '0':
			b.WriteByte(0)
			i++
		case '\n':
			i++
		case '\r':
			i++
			if i+1 < len(body) && body[i+1] == '\n' {
				i++
			}
		case 'x':
			if i+3 < len(body) {
				if v, err := strconv.ParseUint(body[i+2:i+4], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 3
					continue
				}
			}
			if keepUnknownBackslash {
				b.WriteByte('\\')
			}
		case 'u':
			if i+2 < len(body) && body[i+2] == '{' {
				if end := strings.IndexByte(body[i+3:], '}'); end > 0 {
					if v, err := strconv.ParseUint(body[i+3:i+3+end], 16, 32); err == nil && v <= utf8.MaxRune {
						b.WriteRune(rune(v))
						i += 3 + end
						continue
					}
				}
			} else if i+5 < len(body) {
				if v, err := strconv.ParseUint(body[i+2:i+6], 16, 16); err == nil {
					b.WriteRune(rune(v))
					i += 5
					continue
				}
			}
			if keepUnknownBackslash {
				b.WriteByte('\\')
			}
		default:
			if keepUnknownBackslash {
				b.WriteByte('\\')
			}
			b.WriteByte(next)
			i++
		}
	}
	return b.String()
}
