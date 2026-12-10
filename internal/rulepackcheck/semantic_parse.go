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

package rulepackcheck

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// --- Lexer ---

type tokKind uint8

const (
	tokEOF tokKind = iota
	tokIdent
	tokInt
	tokString
	tokBool
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokComma
	tokDot
	tokAnd
	tokOr
	tokNot
	tokEq
	tokNeq
	tokIn
	tokMinus
	tokOther // any valid CEL operator outside our permitted surface (e.g. +, <, ?)
)

type celToken struct {
	kind   tokKind
	text   string
	strVal string
	intVal int64
}

func lexCEL(src string) ([]celToken, bool) {
	var out []celToken
	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Raw string literal: r"...", r'...', R"...", R'...'
		if (c == 'r' || c == 'R') && i+1 < n && (src[i+1] == '"' || src[i+1] == '\'') {
			val, next, ok := scanCELString(src, i+1, true)
			if !ok {
				return nil, false
			}
			out = append(out, celToken{kind: tokString, strVal: val})
			i = next
			continue
		}
		if c == '"' || c == '\'' {
			val, next, ok := scanCELString(src, i, false)
			if !ok {
				return nil, false
			}
			out = append(out, celToken{kind: tokString, strVal: val})
			i = next
			continue
		}
		if c == '&' && i+1 < n && src[i+1] == '&' {
			out = append(out, celToken{kind: tokAnd, text: "&&"})
			i += 2
			continue
		}
		if c == '|' && i+1 < n && src[i+1] == '|' {
			out = append(out, celToken{kind: tokOr, text: "||"})
			i += 2
			continue
		}
		if c == '=' && i+1 < n && src[i+1] == '=' {
			out = append(out, celToken{kind: tokEq, text: "=="})
			i += 2
			continue
		}
		if c == '!' && i+1 < n && src[i+1] == '=' {
			out = append(out, celToken{kind: tokNeq, text: "!="})
			i += 2
			continue
		}
		switch c {
		case '!':
			out = append(out, celToken{kind: tokNot, text: "!"})
			i++
			continue
		case '(':
			out = append(out, celToken{kind: tokLParen, text: "("})
			i++
			continue
		case ')':
			out = append(out, celToken{kind: tokRParen, text: ")"})
			i++
			continue
		case '[':
			out = append(out, celToken{kind: tokLBracket, text: "["})
			i++
			continue
		case ']':
			out = append(out, celToken{kind: tokRBracket, text: "]"})
			i++
			continue
		case ',':
			out = append(out, celToken{kind: tokComma, text: ","})
			i++
			continue
		case '.':
			out = append(out, celToken{kind: tokDot, text: "."})
			i++
			continue
		case '-':
			out = append(out, celToken{kind: tokMinus, text: "-"})
			i++
			continue
		case '+', '*', '/', '%', '<', '>', '?', ':':
			// Valid CEL operators outside our permitted surface; parse to distinguish surface vs syntax.
			text := string(c)
			if (c == '<' || c == '>') && i+1 < n && src[i+1] == '=' {
				text = src[i : i+2]
				i += 2
			} else {
				i++
			}
			out = append(out, celToken{kind: tokOther, text: text})
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			if c == '0' && i+1 < n && (src[i+1] == 'x' || src[i+1] == 'X') {
				i += 2
				for i < n && isHexDigit(src[i]) {
					i++
				}
			} else {
				for i < n && src[i] >= '0' && src[i] <= '9' {
					i++
				}
			}
			// Reject floats / unsigned suffixes / trailing identifier characters.
			if i < n && (src[i] == 'u' || src[i] == 'U' || src[i] == 'e' || src[i] == 'E' || src[i] == '.' || isIdentCont(src[i])) {
				return nil, false
			}
			v, err := strconv.ParseInt(src[start:i], 0, 64)
			if err != nil {
				return nil, false
			}
			out = append(out, celToken{kind: tokInt, text: src[start:i], intVal: v})
			continue
		}
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentCont(src[i]) {
				i++
			}
			word := src[start:i]
			switch word {
			case "true", "false":
				out = append(out, celToken{kind: tokBool, text: word})
			case "in":
				out = append(out, celToken{kind: tokIn, text: word})
			case "null":
				return nil, false
			default:
				// Bytes literal b"..." or b'...' is outside permitted literal surface.
				if (word == "b" || word == "B") && i < n && (src[i] == '"' || src[i] == '\'') {
					return nil, false
				}
				out = append(out, celToken{kind: tokIdent, text: word})
			}
			continue
		}
		return nil, false
	}
	out = append(out, celToken{kind: tokEOF})
	return out, true
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func scanCELString(src string, start int, raw bool) (string, int, bool) {
	n := len(src)
	quote := src[start]
	triple := start+2 < n && src[start+1] == quote && src[start+2] == quote
	i := start + 1
	if triple {
		i = start + 3
	}
	var sb strings.Builder
	for i < n {
		c := src[i]
		if triple {
			if c == quote && i+2 < n && src[i+1] == quote && src[i+2] == quote {
				return sb.String(), i + 3, true
			}
		} else {
			if c == quote {
				return sb.String(), i + 1, true
			}
			if c == '\n' || c == '\r' {
				return "", 0, false
			}
		}
		if raw || c != '\\' {
			sb.WriteByte(c)
			i++
			continue
		}
		i++
		if i >= n {
			return "", 0, false
		}
		esc := src[i]
		i++
		switch esc {
		case '\\', '"', '\'', '`', '?':
			sb.WriteByte(esc)
		case 'a':
			sb.WriteByte('\a')
		case 'b':
			sb.WriteByte('\b')
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte('\v')
		case 'x', 'X':
			if i+2 > n {
				return "", 0, false
			}
			v, err := strconv.ParseUint(src[i:i+2], 16, 8)
			if err != nil {
				return "", 0, false
			}
			sb.WriteRune(rune(v))
			i += 2
		case 'u':
			if i+4 > n {
				return "", 0, false
			}
			v, err := strconv.ParseUint(src[i:i+4], 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", 0, false
			}
			sb.WriteRune(rune(v))
			i += 4
		case 'U':
			if i+8 > n {
				return "", 0, false
			}
			v, err := strconv.ParseUint(src[i:i+8], 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", 0, false
			}
			sb.WriteRune(rune(v))
			i += 8
		default:
			if esc >= '0' && esc <= '3' && i+2 <= n &&
				src[i] >= '0' && src[i] <= '7' &&
				src[i+1] >= '0' && src[i+1] <= '7' {
				v, err := strconv.ParseUint(src[i-1:i+2], 8, 8)
				if err != nil {
					return "", 0, false
				}
				sb.WriteRune(rune(v))
				i += 2
			} else {
				return "", 0, false
			}
		}
	}
	return "", 0, false
}

// --- AST & Parser ---

type astKind uint8

const (
	astIdent astKind = iota + 1
	astBool
	astInt
	astString
	astList
	astSelect
	astUnary
	astBinary
	astCall
	astComprehension
	astUnsupportedOp
)

type celNode struct {
	kind    astKind
	op      string // operator, field name, function/method name, or macro name
	iterVar string // comprehension loop var
	strVal  string
	intVal  int64
	boolVal bool
	left    *celNode
	right   *celNode
	args    []*celNode
	depth   int
}

type celParser struct {
	tokens   []celToken
	pos      int
	nodes    int
	recDepth int
}

func (p *celParser) cur() celToken {
	if p.pos >= len(p.tokens) {
		return celToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *celParser) advance() celToken {
	t := p.cur()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *celParser) countNode(n int) {
	p.nodes += n
}

func (p *celParser) parse() (*celNode, SemanticCompileCode) {
	node, code := p.parseOr()
	if code != CompileOK {
		return nil, code
	}
	if p.cur().kind != tokEOF {
		return nil, CompileSyntax
	}
	return node, CompileOK
}

func (p *celParser) enter() bool {
	p.recDepth++
	return p.recDepth <= maxParserRecursion
}

func (p *celParser) leave() {
	p.recDepth--
}

func (p *celParser) parseOr() (*celNode, SemanticCompileCode) {
	if !p.enter() {
		return nil, CompileSyntax
	}
	defer p.leave()

	left, code := p.parseAnd()
	if code != CompileOK {
		return nil, code
	}
	for p.cur().kind == tokOr {
		p.advance()
		right, code := p.parseAnd()
		if code != CompileOK {
			return nil, code
		}
		p.countNode(1)
		left = &celNode{
			kind:  astBinary,
			op:    "||",
			left:  left,
			right: right,
			depth: 1 + maxInt(left.depth, right.depth),
		}
	}
	return left, CompileOK
}

func (p *celParser) parseAnd() (*celNode, SemanticCompileCode) {
	if !p.enter() {
		return nil, CompileSyntax
	}
	defer p.leave()

	left, code := p.parseRel()
	if code != CompileOK {
		return nil, code
	}
	for p.cur().kind == tokAnd {
		p.advance()
		right, code := p.parseRel()
		if code != CompileOK {
			return nil, code
		}
		p.countNode(1)
		left = &celNode{
			kind:  astBinary,
			op:    "&&",
			left:  left,
			right: right,
			depth: 1 + maxInt(left.depth, right.depth),
		}
	}
	return left, CompileOK
}

func (p *celParser) parseRel() (*celNode, SemanticCompileCode) {
	if !p.enter() {
		return nil, CompileSyntax
	}
	defer p.leave()

	left, code := p.parseOtherBinary()
	if code != CompileOK {
		return nil, code
	}
	for p.cur().kind == tokEq || p.cur().kind == tokNeq || p.cur().kind == tokIn {
		op := p.advance().text
		right, code := p.parseOtherBinary()
		if code != CompileOK {
			return nil, code
		}
		p.countNode(1)
		left = &celNode{
			kind:  astBinary,
			op:    op,
			left:  left,
			right: right,
			depth: 1 + maxInt(left.depth, right.depth),
		}
	}
	return left, CompileOK
}

func (p *celParser) parseOtherBinary() (*celNode, SemanticCompileCode) {
	left, code := p.parseUnary()
	if code != CompileOK {
		return nil, code
	}
	for p.cur().kind == tokOther || p.cur().kind == tokMinus {
		op := p.advance().text
		right, code := p.parseUnary()
		if code != CompileOK {
			return nil, code
		}
		p.countNode(1)
		left = &celNode{
			kind:  astUnsupportedOp,
			op:    op,
			left:  left,
			right: right,
			depth: 1 + maxInt(left.depth, right.depth),
		}
	}
	return left, CompileOK
}

func (p *celParser) parseUnary() (*celNode, SemanticCompileCode) {
	if !p.enter() {
		return nil, CompileSyntax
	}
	defer p.leave()

	if p.cur().kind == tokNot {
		p.advance()
		operand, code := p.parseUnary()
		if code != CompileOK {
			return nil, code
		}
		p.countNode(1)
		return &celNode{
			kind:  astUnary,
			op:    "!",
			left:  operand,
			depth: 1 + operand.depth,
		}, CompileOK
	}
	if p.cur().kind == tokMinus {
		p.advance()
		if p.cur().kind == tokInt {
			t := p.advance()
			p.countNode(1)
			return &celNode{kind: astInt, intVal: -t.intVal, depth: 1}, CompileOK
		}
		operand, code := p.parseUnary()
		if code != CompileOK {
			return nil, code
		}
		p.countNode(1)
		return &celNode{
			kind:  astUnsupportedOp,
			op:    "-",
			left:  operand,
			depth: 1 + operand.depth,
		}, CompileOK
	}
	return p.parsePostfix()
}

func (p *celParser) parsePostfix() (*celNode, SemanticCompileCode) {
	node, code := p.parsePrimary()
	if code != CompileOK {
		return nil, code
	}
	for {
		if p.cur().kind == tokDot {
			p.advance()
			if p.cur().kind != tokIdent {
				return nil, CompileSyntax
			}
			name := p.advance().text
			if p.cur().kind == tokLParen {
				args, code := p.parseArgList()
				if code != CompileOK {
					return nil, code
				}
				switch name {
				case "exists", "all", "exists_one":
					if len(args) != 2 || args[0].kind != astIdent {
						return nil, CompileSyntax
					}
					// Comprehension expands in cel-go to ~7 AST nodes.
					p.countNode(7)
					node = &celNode{
						kind:    astComprehension,
						op:      name,
						iterVar: args[0].op,
						left:    node,
						right:   args[1],
						depth:   2 + maxInt(node.depth, args[1].depth),
					}
				default:
					p.countNode(1)
					maxArgDepth := node.depth
					for _, a := range args {
						maxArgDepth = maxInt(maxArgDepth, a.depth)
					}
					node = &celNode{
						kind:  astCall,
						op:    name,
						left:  node,
						args:  args,
						depth: 1 + maxArgDepth,
					}
				}
				continue
			}
			p.countNode(1)
			node = &celNode{
				kind:  astSelect,
				op:    name,
				left:  node,
				depth: 1 + node.depth,
			}
			continue
		}
		if p.cur().kind == tokLBracket {
			// Index operator x[i] is valid CEL syntax but outside our permitted surface.
			p.advance()
			idx, code := p.parseOr()
			if code != CompileOK {
				return nil, code
			}
			if p.cur().kind != tokRBracket {
				return nil, CompileSyntax
			}
			p.advance()
			p.countNode(1)
			node = &celNode{
				kind:  astUnsupportedOp,
				op:    "_[ _ ]",
				left:  node,
				right: idx,
				depth: 1 + maxInt(node.depth, idx.depth),
			}
			continue
		}
		break
	}
	return node, CompileOK
}

func (p *celParser) parsePrimary() (*celNode, SemanticCompileCode) {
	if !p.enter() {
		return nil, CompileSyntax
	}
	defer p.leave()

	t := p.cur()
	switch t.kind {
	case tokLParen:
		p.advance()
		inner, code := p.parseOr()
		if code != CompileOK {
			return nil, code
		}
		if p.cur().kind != tokRParen {
			return nil, CompileSyntax
		}
		p.advance()
		return inner, CompileOK
	case tokLBracket:
		p.advance()
		var elems []*celNode
		maxElemDepth := 0
		if p.cur().kind != tokRBracket {
			for {
				if p.nodes > maxExpressionNodes {
					return nil, CompileASTNodes
				}
				elem, code := p.parseOr()
				if code != CompileOK {
					return nil, code
				}
				elems = append(elems, elem)
				maxElemDepth = maxInt(maxElemDepth, elem.depth)
				if p.cur().kind == tokComma {
					p.advance()
					if p.cur().kind == tokRBracket {
						break
					}
					continue
				}
				break
			}
		}
		if p.cur().kind != tokRBracket {
			return nil, CompileSyntax
		}
		p.advance()
		p.countNode(1)
		return &celNode{kind: astList, args: elems, depth: 1 + maxElemDepth}, CompileOK
	case tokBool:
		p.advance()
		p.countNode(1)
		return &celNode{kind: astBool, boolVal: t.text == "true", depth: 1}, CompileOK
	case tokInt:
		p.advance()
		p.countNode(1)
		return &celNode{kind: astInt, intVal: t.intVal, depth: 1}, CompileOK
	case tokString:
		p.advance()
		p.countNode(1)
		return &celNode{kind: astString, strVal: t.strVal, depth: 1}, CompileOK
	case tokIdent:
		p.advance()
		if p.cur().kind == tokLParen {
			args, code := p.parseArgList()
			if code != CompileOK {
				return nil, code
			}
			p.countNode(1)
			maxArgDepth := 0
			for _, a := range args {
				maxArgDepth = maxInt(maxArgDepth, a.depth)
			}
			return &celNode{kind: astCall, op: t.text, args: args, depth: 1 + maxArgDepth}, CompileOK
		}
		p.countNode(1)
		return &celNode{kind: astIdent, op: t.text, depth: 1}, CompileOK
	default:
		return nil, CompileSyntax
	}
}

func (p *celParser) parseArgList() ([]*celNode, SemanticCompileCode) {
	if p.cur().kind != tokLParen {
		return nil, CompileSyntax
	}
	p.advance()
	var args []*celNode
	if p.cur().kind != tokRParen {
		for {
			arg, code := p.parseOr()
			if code != CompileOK {
				return nil, code
			}
			args = append(args, arg)
			if p.cur().kind == tokComma {
				p.advance()
				continue
			}
			break
		}
	}
	if p.cur().kind != tokRParen {
		return nil, CompileSyntax
	}
	p.advance()
	return args, CompileOK
}
