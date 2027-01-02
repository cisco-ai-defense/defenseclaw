// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"net"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

type miscTokKind uint8

const (
	mtIdent miscTokKind = iota
	mtString
	mtBacktick
	mtNumber
	mtPunct
	mtNewline
)

type miscTok struct {
	kind   miscTokKind
	text   string
	line   int
	interp bool
}

func miscLuaLongBracket(s string, i int, line *int) (body string, next int, ok bool) {
	if i >= len(s) || s[i] != '[' {
		return "", i, false
	}
	j := i + 1
	for j < len(s) && s[j] == '=' {
		j++
	}
	if j >= len(s) || s[j] != '[' {
		return "", i, false
	}
	closeSeq := "]" + strings.Repeat("=", j-i-1) + "]"
	start := j + 1
	if start < len(s) && s[start] == '\n' {
		start++
		*line++
	} else if start+1 < len(s) && s[start] == '\r' && s[start+1] == '\n' {
		start += 2
		*line++
	}
	if idx := strings.Index(s[start:], closeSeq); idx >= 0 {
		body = s[start : start+idx]
		*line += strings.Count(body, "\n")
		return body, start + idx + len(closeSeq), true
	}
	*line += strings.Count(s[start:], "\n")
	return s[start:], len(s), true
}

func miscLexQuoted(lang Language, s string, i int, quote byte, line *int) (string, bool, int) {
	i++
	var b strings.Builder
	interp := false
	for i < len(s) {
		c := s[i]
		if c == quote {
			return b.String(), interp, i + 1
		}
		if c == '\n' {
			*line++
		}
		if c == '\\' && i+1 < len(s) {
			nx := s[i+1]
			if quote == '\'' && lang == LangPHP && nx != '\'' && nx != '\\' {
				b.WriteByte(c)
				i++
				continue
			}
			i += 2
			switch nx {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\n':
				*line++
			default:
				b.WriteByte(nx)
			}
			continue
		}
		if lang == LangPHP && (quote == '"' || quote == '`') && c == '$' && i+1 < len(s) {
			nx := s[i+1]
			if nx == '{' || nx == '_' || (nx >= 'a' && nx <= 'z') || (nx >= 'A' && nx <= 'Z') {
				interp = true
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), interp, i
}

func miscAwkRegexOK(toks []miscTok) bool {
	for k := len(toks) - 1; k >= 0; k-- {
		t := toks[k]
		if t.kind == mtNewline {
			return true
		}
		return t.kind == mtPunct && t.text != ")" && t.text != "]"
	}
	return true
}

func miscLex(lang Language, s string) []miscTok {
	var toks []miscTok
	line, n := 1, len(s)
	for i := 0; i < n; {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '\n':
			if lang == LangAwk {
				toks = append(toks, miscTok{kind: mtNewline, text: "\n", line: line})
			}
			line++
			i++
		case lang == LangAwk && c == '\\' && i+1 < n && s[i+1] == '\n':
			line++
			i += 2
		case (lang == LangPHP || lang == LangR || lang == LangAwk) && c == '#':
			for i < n && s[i] != '\n' {
				i++
			}
		case lang == LangPHP && c == '/' && i+1 < n && s[i+1] == '/':
			for i < n && s[i] != '\n' {
				i++
			}
		case lang == LangPHP && c == '/' && i+1 < n && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return toks
			}
			line += strings.Count(s[i+2:i+2+end], "\n")
			i += end + 4
		case lang == LangLua && c == '-' && i+1 < n && s[i+1] == '-':
			if _, next, ok := miscLuaLongBracket(s, i+2, &line); ok {
				i = next
			} else {
				for i < n && s[i] != '\n' {
					i++
				}
			}
		case lang == LangPHP && c == '<' && i+1 < n && s[i+1] == '?':
			i += 2
			if i+3 <= n && strings.EqualFold(s[i:i+3], "php") {
				i += 3
			}
		case lang == LangPHP && c == '?' && i+1 < n && s[i+1] == '>':
			i += 2
		case c == '"' || (c == '\'' && lang != LangAwk):
			ln := line
			val, interp, next := miscLexQuoted(lang, s, i, c, &line)
			toks = append(toks, miscTok{kind: mtString, text: val, line: ln, interp: interp})
			i = next
		case lang == LangPHP && c == '`':
			ln := line
			val, interp, next := miscLexQuoted(lang, s, i, '`', &line)
			toks = append(toks, miscTok{kind: mtBacktick, text: val, line: ln, interp: interp})
			i = next
		case lang == LangLua && c == '[' && i+1 < n && (s[i+1] == '[' || s[i+1] == '='):
			ln := line
			if val, next, ok := miscLuaLongBracket(s, i, &line); ok {
				toks = append(toks, miscTok{kind: mtString, text: val, line: ln})
				i = next
			} else {
				toks = append(toks, miscTok{kind: mtPunct, text: "[", line: line})
				i++
			}
		case lang == LangAwk && c == '/' && miscAwkRegexOK(toks):
			for i++; i < n && s[i] != '\n'; i++ {
				if s[i] == '\\' && i+1 < n {
					i++
				} else if s[i] == '/' {
					i++
					break
				}
			}
			toks = append(toks, miscTok{kind: mtPunct, text: "REGEX", line: line})
		case c >= '0' && c <= '9':
			start := i
			for i < n && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
				i++
			}
			toks = append(toks, miscTok{kind: mtNumber, text: s[start:i], line: line})
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || ((lang == LangPHP || lang == LangAwk) && c == '$'):
			start := i
			for i++; i < n && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || (lang == LangR && s[i] == '.')); i++ {
			}
			toks = append(toks, miscTok{kind: mtIdent, text: s[start:i], line: line})
		default:
			if i+1 < n {
				switch two := s[i : i+2]; two {
				case ">>", "|&", "<-", "..", "->", "::", "==", "!=", "<=", ">=", "&&", "||", "!~":
					toks = append(toks, miscTok{kind: mtPunct, text: two, line: line})
					i += 2
					continue
				}
			}
			toks = append(toks, miscTok{kind: mtPunct, text: s[i : i+1], line: line})
			i++
		}
	}
	return toks
}

func miscTrimNL(toks []miscTok) []miscTok {
	for len(toks) > 0 && toks[0].kind == mtNewline {
		toks = toks[1:]
	}
	for len(toks) > 0 && toks[len(toks)-1].kind == mtNewline {
		toks = toks[:len(toks)-1]
	}
	return toks
}

func miscSplitArgs(toks []miscTok, open int) ([][]miscTok, int) {
	var args [][]miscTok
	depth, start := 0, open+1
	for i := open + 1; i < len(toks); i++ {
		if toks[i].kind != mtPunct {
			continue
		}
		switch toks[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 && toks[i].text == ")" {
				if i > start {
					args = append(args, miscTrimNL(toks[start:i]))
				}
				return args, i
			}
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				args = append(args, miscTrimNL(toks[start:i]))
				start = i + 1
			}
		}
	}
	return nil, -1
}

func (m *miscWalker) evalExpr(expr []miscTok) (string, bool) {
	expr = miscTrimNL(expr)
	for len(expr) >= 2 && expr[0].kind == mtPunct && expr[0].text == "(" && expr[len(expr)-1].kind == mtPunct && expr[len(expr)-1].text == ")" {
		if _, cl := miscSplitArgs(expr, 0); cl == len(expr)-1 {
			expr = miscTrimNL(expr[1 : len(expr)-1])
		} else {
			break
		}
	}
	if len(expr) == 0 {
		return "", false
	}
	if op := map[Language]string{LangPHP: ".", LangLua: ".."}[m.lang]; op != "" {
		depth := 0
		for i, t := range expr {
			if t.kind != mtPunct {
				continue
			}
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			case op:
				if depth == 0 {
					l, lok := m.evalExpr(expr[:i])
					r, rok := m.evalExpr(expr[i+1:])
					if lok && rok && len(l)+len(r) <= MaxBodyBytes {
						return l + r, true
					}
					return "", false
				}
			}
		}
	}
	if len(expr) == 1 {
		switch expr[0].kind {
		case mtString:
			return expr[0].text, !expr[0].interp
		case mtNumber:
			return expr[0].text, true
		case mtIdent:
			return m.vars.lookupSingle(expr[0].text)
		}
		return "", false
	}
	if m.lang == LangAwk {
		var sb strings.Builder
		for _, t := range expr {
			if t.kind == mtString {
				sb.WriteString(t.text)
			} else if t.kind == mtIdent {
				v, ok := m.vars.lookupSingle(t.text)
				if !ok {
					return "", false
				}
				sb.WriteString(v)
			} else {
				return "", false
			}
			if sb.Len() > MaxBodyBytes {
				return "", false
			}
		}
		return sb.String(), true
	}
	if expr[0].kind == mtIdent && len(expr) >= 3 && expr[1].kind == mtPunct && expr[1].text == "(" {
		if args, cl := miscSplitArgs(expr, 1); cl == len(expr)-1 {
			if m.lang == LangPHP && len(args) >= 1 {
				if lit, ok := m.evalExpr(args[0]); ok {
					switch strings.ToLower(expr[0].text) {
					case "base64_decode":
						return decodeBase64Literal(lit)
					case "hex2bin":
						return decodeHexLiteral(lit)
					}
				}
			} else if m.lang == LangR && expr[0].text == "paste0" {
				var sb strings.Builder
				for _, a := range args {
					v, ok := m.evalExpr(a)
					if !ok || sb.Len()+len(v) > MaxBodyBytes {
						return "", false
					}
					sb.WriteString(v)
				}
				return sb.String(), true
			}
		}
	}
	return "", false
}

func (m *miscWalker) findStmtEnd(start int) int {
	depth := 0
	for i := start; i < len(m.toks); i++ {
		if m.toks[i].kind == mtNewline && depth == 0 {
			return i
		}
		if m.toks[i].kind == mtPunct {
			switch m.toks[i].text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return i
				}
				depth--
			case ";":
				if depth == 0 {
					return i
				}
			}
		}
	}
	return len(m.toks)
}

func (m *miscWalker) evalRVec(expr []miscTok) ([]string, bool) {
	expr = miscTrimNL(expr)
	if len(expr) >= 3 && expr[0].kind == mtIdent && expr[0].text == "c" && expr[1].kind == mtPunct && expr[1].text == "(" {
		if args, cl := miscSplitArgs(expr, 1); cl == len(expr)-1 {
			out := make([]string, 0, len(args))
			for _, a := range args {
				s, ok := m.evalExpr(a)
				if !ok {
					return nil, false
				}
				out = append(out, s)
			}
			return out, true
		}
	}
	if s, ok := m.evalExpr(expr); ok {
		return []string{s}, true
	}
	return nil, false
}

type miscBraceCond struct {
	depth   int
	pending bool
	stack   []bool
}

func (c *miscBraceCond) brace(tok string) {
	if tok == "{" {
		c.stack = append(c.stack, c.pending)
		if c.pending {
			c.depth++
			c.pending = false
		}
	} else if tok == "}" && len(c.stack) > 0 {
		if c.stack[len(c.stack)-1] {
			c.depth--
		}
		c.stack = c.stack[:len(c.stack)-1]
	}
}

func miscIsHTTPURL(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func miscOpenKind(mode string) effects.CodeOpKind {
	switch {
	case strings.Contains(mode, "a"):
		return effects.CodeOpFileAppend
	case strings.ContainsAny(mode, "wxc+"):
		return effects.CodeOpFileWrite
	default:
		return effects.CodeOpFileRead
	}
}

func miscParseRArgs(args [][]miscTok) (pos [][]miscTok, named map[string][]miscTok) {
	named = make(map[string][]miscTok)
	for _, a := range args {
		if len(a) >= 3 && a[0].kind == mtIdent && a[1].kind == mtPunct && a[1].text == "=" {
			named[a[0].text] = a[2:]
		} else {
			pos = append(pos, a)
		}
	}
	return pos, named
}

func parseAwkInetHost(s string) (string, bool) {
	if !strings.HasPrefix(s, "/inet") {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(s, "/"), "/")
	if len(parts) < 5 || (parts[0] != "inet" && parts[0] != "inet4" && parts[0] != "inet6") || (parts[1] != "tcp" && parts[1] != "udp") || parts[3] == "" {
		return "", false
	}
	if parts[4] != "" && parts[4] != "0" {
		return net.JoinHostPort(parts[3], parts[4]), true
	}
	return parts[3], true
}
