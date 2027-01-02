// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"
)

// flattenCallArgs unwraps list_expression nodes into a flat slice of argument expressions.
func (e *perlExtractor) flattenCallArgs(nodes []*gotreesitter.Node) []*gotreesitter.Node {
	var out []*gotreesitter.Node
	for _, n := range nodes {
		if n == nil || !n.IsNamed() {
			continue
		}
		if n.Type(e.lang) == "list_expression" {
			out = append(out, e.listItems(n)...)
		} else {
			out = append(out, n)
		}
	}
	return out
}

func (e *perlExtractor) listItems(list *gotreesitter.Node) []*gotreesitter.Node {
	var out []*gotreesitter.Node
	for _, c := range list.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "list_expression" {
			out = append(out, e.listItems(c)...)
		} else {
			out = append(out, c)
		}
	}
	return out
}

func (e *perlExtractor) unwrapSingleNamedChild(n *gotreesitter.Node) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	var found *gotreesitter.Node
	for _, c := range n.Children() {
		if c != nil && c.IsNamed() {
			if found != nil {
				return nil
			}
			found = c
		}
	}
	return found
}

// evalListArg evaluates an argument node into 1+ static strings (handling qw(...)).
func (e *perlExtractor) evalListArg(n *gotreesitter.Node, scope *constScope) ([]string, bool) {
	if n == nil {
		return nil, false
	}
	switch n.Type(e.lang) {
	case "quoted_word_list":
		return e.evalQuotedWordList(n)
	case "list_expression":
		var out []string
		for _, item := range e.listItems(n) {
			vals, ok := e.evalListArg(item, scope)
			if !ok {
				return nil, false
			}
			out = append(out, vals...)
		}
		return out, true
	}
	s, ok := e.evalString(n, scope, 0)
	if !ok {
		return nil, false
	}
	return []string{s}, true
}

func (e *perlExtractor) evalQuotedWordList(n *gotreesitter.Node) ([]string, bool) {
	content, ok := e.evalSingleQuotedContent(n.Children())
	if !ok {
		return nil, false
	}
	return strings.Fields(content), true
}

// isPureLiteralString reports whether n is a pure compile-time literal string
// (single-quoted, q(), non-interpolated double-quoted/qq(), or literal `.`
// concatenation of pure literals — no variable references).
func (e *perlExtractor) isPureLiteralString(n *gotreesitter.Node, depth int) bool {
	if n == nil || depth > maxPerlWalkDepth {
		return false
	}
	switch n.Type(e.lang) {
	case "string_literal":
		return true
	case "interpolated_string_literal":
		_, ok := e.evalInterpolatedContent(n.Children(), nil, depth+1, false)
		return ok
	case "binary_expression":
		var left, right *gotreesitter.Node
		var op string
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "left":
				if c.IsNamed() {
					left = c
				}
			case "right":
				if c.IsNamed() {
					right = c
				}
			case "operator":
				op = nodeText(c, e.srcBytes)
			}
		}
		return op == "." && e.isPureLiteralString(left, depth+1) && e.isPureLiteralString(right, depth+1)
	}
	return false
}

func (e *perlExtractor) evalStringOrNumber(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	if n == nil || depth > maxPerlWalkDepth {
		return "", false
	}
	if n.Type(e.lang) == "number" {
		s := strings.ReplaceAll(strings.TrimSpace(nodeText(n, e.srcBytes)), "_", "")
		if s == "" {
			return "", false
		}
		return s, true
	}
	return e.evalString(n, scope, depth)
}

// evalString conservatively evaluates n to a static string.
func (e *perlExtractor) evalString(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	if n == nil || depth > maxPerlWalkDepth {
		return "", false
	}
	switch n.Type(e.lang) {
	case "string_literal":
		return e.evalSingleQuotedContent(n.Children())

	case "interpolated_string_literal":
		return e.evalInterpolatedContent(n.Children(), scope, depth+1, true)

	case "autoquoted_bareword":
		return nodeText(n, e.srcBytes), true

	case "binary_expression":
		var left, right *gotreesitter.Node
		var op string
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "left":
				if c.IsNamed() {
					left = c
				}
			case "right":
				if c.IsNamed() {
					right = c
				}
			case "operator":
				op = nodeText(c, e.srcBytes)
			}
		}
		if op != "." {
			return "", false
		}
		lv, lok := e.evalString(left, scope, depth+1)
		if !lok {
			return "", false
		}
		rv, rok := e.evalString(right, scope, depth+1)
		if !rok {
			return "", false
		}
		return lv + rv, true

	case "scalar":
		if scope == nil {
			return "", false
		}
		name, ok := e.scalarVarName(n)
		if !ok {
			return "", false
		}
		return scope.lookupSingle(name)

	case "hash_element_expression":
		return e.evalEnvHashElement(n, scope, depth+1)

	case "array_element_expression":
		return e.evalArgvElement(n, depth+1)

	case "parenthesized_expression":
		if inner := e.unwrapSingleNamedChild(n); inner != nil {
			return e.evalString(inner, scope, depth+1)
		}

	case "list_expression":
		if items := e.listItems(n); len(items) == 1 {
			return e.evalString(items[0], scope, depth+1)
		}

	case "function_call_expression", "ambiguous_function_call_expression", "func1op_call_expression":
		return e.evalDecodeCall(n, scope, depth+1)
	}
	return "", false
}

func (e *perlExtractor) evalSingleQuotedContent(children []*gotreesitter.Node) (string, bool) {
	var contentNode *gotreesitter.Node
	for _, c := range children {
		if c != nil && c.IsNamed() && c.Type(e.lang) == "string_content" {
			contentNode = c
			break
		}
	}
	if contentNode == nil {
		return "", true
	}
	start, end := contentNode.StartByte(), contentNode.EndByte()
	if int(end) > len(e.srcBytes) || start > end {
		return "", false
	}
	cChildren := contentNode.Children()
	if len(cChildren) == 0 {
		return string(e.srcBytes[start:end]), true
	}

	var sb strings.Builder
	cursor := start
	for _, ch := range cChildren {
		if ch == nil {
			continue
		}
		cs, ce := ch.StartByte(), ch.EndByte()
		if cs < cursor || ce > end {
			return "", false
		}
		if cs > cursor {
			sb.Write(e.srcBytes[cursor:cs])
		}
		raw := string(e.srcBytes[cs:ce])
		switch ch.Type(e.lang) {
		case "escaped_delimiter":
			if len(raw) >= 2 && raw[0] == '\\' {
				sb.WriteString(raw[1:])
			} else {
				sb.WriteString(raw)
			}
		case "escape_sequence":
			if raw == `\\` {
				sb.WriteByte('\\')
			} else {
				sb.WriteString(raw)
			}
		default:
			sb.WriteString(raw)
		}
		cursor = ce
	}
	if cursor < end {
		sb.Write(e.srcBytes[cursor:end])
	}
	return sb.String(), true
}

func (e *perlExtractor) evalInterpolatedContent(children []*gotreesitter.Node, scope *constScope, depth int, allowVarInterp bool) (string, bool) {
	var contentNode *gotreesitter.Node
	for _, c := range children {
		if c != nil && c.IsNamed() && c.Type(e.lang) == "string_content" {
			contentNode = c
			break
		}
	}
	if contentNode == nil {
		return "", true
	}
	start, end := contentNode.StartByte(), contentNode.EndByte()
	if int(end) > len(e.srcBytes) || start > end {
		return "", false
	}
	cChildren := contentNode.Children()
	if len(cChildren) == 0 {
		return string(e.srcBytes[start:end]), true
	}

	var sb strings.Builder
	cursor := start
	for _, ch := range cChildren {
		if ch == nil {
			continue
		}
		cs, ce := ch.StartByte(), ch.EndByte()
		if cs < cursor || ce > end {
			return "", false
		}
		if cs > cursor {
			sb.Write(e.srcBytes[cursor:cs])
		}
		ct := ch.Type(e.lang)
		switch ct {
		case "not-interpolated":
			sb.Write(e.srcBytes[cs:ce])
		case "escaped_delimiter":
			raw := string(e.srcBytes[cs:ce])
			if len(raw) >= 2 && raw[0] == '\\' {
				sb.WriteString(raw[1:])
			} else {
				sb.WriteString(raw)
			}
		case "escape_sequence":
			unesc, ok := unescapePerlDoubleQuote(string(e.srcBytes[cs:ce]))
			if !ok {
				return "", false
			}
			sb.WriteString(unesc)
		case "scalar", "hash_element_expression", "array_element_expression":
			if !allowVarInterp {
				return "", false
			}
			v, ok := e.evalString(ch, scope, depth+1)
			if !ok {
				return "", false
			}
			sb.WriteString(v)
		default:
			// Unresolved interpolation (e.g. @arr, slices, method calls).
			return "", false
		}
		cursor = ce
	}
	if cursor < end {
		sb.Write(e.srcBytes[cursor:end])
	}
	return sb.String(), true
}

func (e *perlExtractor) evalCommandString(children []*gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	// Single-quoted `qx'...'` does NOT interpolate variables.
	isQX := false
	singleQuoted := false
	for _, c := range children {
		if c == nil || c.IsNamed() {
			continue
		}
		ct := c.Type(e.lang)
		if ct == "qx" {
			isQX = true
			continue
		}
		if isQX && nodeText(c, e.srcBytes) == "'" {
			singleQuoted = true
			break
		}
		if ct == "'" && isQX {
			// Opening delimiter wasn't single quote.
			break
		}
	}
	if singleQuoted {
		return e.evalSingleQuotedContent(children)
	}
	return e.evalInterpolatedContent(children, scope, depth+1, true)
}

func unescapePerlDoubleQuote(raw string) (string, bool) {
	if len(raw) < 2 || raw[0] != '\\' {
		return raw, true
	}
	switch raw[1] {
	case 'n':
		return "\n", true
	case 'r':
		return "\r", true
	case 't':
		return "\t", true
	case 'f':
		return "\f", true
	case 'b':
		return "\b", true
	case 'a':
		return "\a", true
	case 'e':
		return "\x1b", true
	case '\\', '"', '\'', '$', '@', '%', '/', '{', '}', '[', ']', '(', ')', '`', '-':
		return raw[1:], true
	case 'x':
		if len(raw) == 4 {
			v, err := strconv.ParseUint(raw[2:], 16, 8)
			if err == nil {
				return string([]byte{byte(v)}), true
			}
		}
		return "", false
	case 'U', 'L', 'Q', 'u', 'l', 'E', 'F', 'N', 'c', 'o':
		// Case-folding / Unicode named / control escapes: bail conservatively.
		return "", false
	default:
		if len(raw) == 2 && (raw[1] < '0' || raw[1] > '9') &&
			(raw[1] < 'a' || raw[1] > 'z') && (raw[1] < 'A' || raw[1] > 'Z') {
			return raw[1:], true
		}
		return "", false
	}
}

func (e *perlExtractor) evalEnvHashElement(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	var hashNode, keyNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "hash":
			hashNode = c
		case "key":
			keyNode = c
		}
	}
	if hashNode == nil || keyNode == nil || nodeText(hashNode, e.srcBytes) != "$ENV" {
		return "", false
	}
	key, ok := e.evalString(keyNode, scope, depth+1)
	if !ok || key != "HOME" {
		return "", false
	}
	if e.src.Foreign {
		return "", false
	}
	if e.src.Home != "" {
		home := e.src.Home
		if len(home) > 1 {
			home = strings.TrimRight(home, `/\`)
		}
		return home, true
	}
	return "~", true
}

func (e *perlExtractor) evalArgvElement(n *gotreesitter.Node, depth int) (string, bool) {
	var arrNode, idxNode *gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		switch n.FieldNameForChild(i, e.lang) {
		case "array":
			arrNode = c
		case "index":
			idxNode = c
		}
	}
	if arrNode == nil || idxNode == nil || nodeText(arrNode, e.srcBytes) != "$ARGV" {
		return "", false
	}
	idx, ok := e.evalIntLiteral(idxNode)
	if !ok {
		return "", false
	}
	if idx < 0 {
		idx = len(e.src.Args) + idx
	}
	return argWordStatic(e.src.Args, idx)
}

func (e *perlExtractor) evalIntLiteral(n *gotreesitter.Node) (int, bool) {
	if n == nil {
		return 0, false
	}
	switch n.Type(e.lang) {
	case "number":
		raw := strings.ReplaceAll(strings.TrimSpace(nodeText(n, e.srcBytes)), "_", "")
		v, err := strconv.Atoi(raw)
		if err != nil {
			return 0, false
		}
		return v, true
	case "unary_expression":
		var op string
		var operand *gotreesitter.Node
		for i, c := range n.Children() {
			if c == nil {
				continue
			}
			switch n.FieldNameForChild(i, e.lang) {
			case "operator":
				op = nodeText(c, e.srcBytes)
			case "operand":
				if c.IsNamed() {
					operand = c
				}
			}
		}
		v, ok := e.evalIntLiteral(operand)
		if !ok {
			return 0, false
		}
		switch op {
		case "-":
			return -v, true
		case "+":
			return v, true
		}
	}
	return 0, false
}

// scalarVarName returns "$name" for a simple identifier scalar ($x or ${x}).
func (e *perlExtractor) scalarVarName(n *gotreesitter.Node) (string, bool) {
	if n == nil || n.Type(e.lang) != "scalar" {
		return "", false
	}
	for _, c := range n.Children() {
		if c == nil || !c.IsNamed() {
			continue
		}
		if c.Type(e.lang) == "varname" {
			if len(c.Children()) != 0 {
				return "", false
			}
			name := nodeText(c, e.srcBytes)
			if !isSimplePerlIdent(name) {
				return "", false
			}
			return "$" + name, true
		}
	}
	return "", false
}

func isSimplePerlIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if i == 0 {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && ch != '_' {
				return false
			}
			continue
		}
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '_' {
			return false
		}
	}
	// Special variable $_ should never be tracked as a constant across statements.
	return s != "_"
}

func (e *perlExtractor) evalDecodeCall(n *gotreesitter.Node, scope *constScope, depth int) (string, bool) {
	var fnNode *gotreesitter.Node
	var argContainer []*gotreesitter.Node
	for i, c := range n.Children() {
		if c == nil {
			continue
		}
		field := n.FieldNameForChild(i, e.lang)
		ct := c.Type(e.lang)
		if field == "function" || (fnNode == nil && ct == "function") {
			fnNode = c
			continue
		}
		if c.IsNamed() {
			argContainer = append(argContainer, c)
		}
	}
	if fnNode == nil {
		return "", false
	}
	fn := strings.TrimPrefix(nodeText(fnNode, e.srcBytes), "CORE::")
	args := e.flattenCallArgs(argContainer)
	switch fn {
	case "decode_base64", "MIME::Base64::decode_base64":
		if len(args) == 1 {
			if lit, ok := e.evalString(args[0], scope, depth+1); ok {
				return decodeBase64Literal(lit)
			}
		}
	case "pack":
		if len(args) == 2 {
			tmpl, ok1 := e.evalString(args[0], scope, depth+1)
			lit, ok2 := e.evalString(args[1], scope, depth+1)
			if ok1 && ok2 && strings.TrimSpace(tmpl) == "H*" {
				return decodeHexLiteral(lit)
			}
		}
	}
	return "", false
}
