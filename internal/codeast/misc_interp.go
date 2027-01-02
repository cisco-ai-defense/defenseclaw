// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

const miscMaxWork = 4_000_000

func extractMiscInterpDepth(lang Language, src effects.CodeSource, timeoutMicros uint64, depth int) (reading effects.CodeReading) {
	defer func() {
		if recover() != nil {
			reading = effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopUnread}
		}
	}()
	raw := []byte(src.Code)
	if stop := preflight(raw); stop != StopNone {
		return effects.CodeReading{Language: lang.String(), Stop: mapStop(stop)}
	}
	if !utf8.Valid(raw) {
		return effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopEncoding}
	}
	m := &miscWalker{
		lang:     lang,
		src:      src,
		toks:     miscLex(lang, src.Code),
		vars:     newConstScope(nil),
		deadline: time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond),
		depth:    depth,
	}
	switch lang {
	case LangPHP:
		m.walkPHP()
	case LangLua:
		m.walkLua()
	case LangR:
		m.walkR()
	case LangAwk:
		m.walkAwk()
	default:
		return effects.CodeReading{Language: lang.String(), Stop: effects.CodeStopUnread}
	}
	if m.limited {
		return effects.CodeReading{Language: lang.String(), Ops: m.col.ops, Dynamic: m.col.dynamic, Stop: effects.CodeStopLimit}
	}
	return effects.CodeReading{Language: lang.String(), Ops: m.col.ops, Dynamic: m.col.dynamic, Complete: true}
}

type miscWalker struct {
	lang     Language
	src      effects.CodeSource
	toks     []miscTok
	vars     *constScope
	col      opCollector
	deadline time.Time
	depth    int
	work     int
	limited  bool
}

func (m *miscWalker) spend(n int) bool {
	if m.limited {
		return false
	}
	if n < 1 {
		n = 1
	}
	prev := m.work
	m.work += n
	if m.work > miscMaxWork {
		m.limited = true
		return false
	}
	if (prev>>12) != (m.work>>12) && !m.deadline.IsZero() && time.Now().After(m.deadline) {
		m.limited = true
		return false
	}
	return true
}

func (m *miscWalker) assign(name, val string, ok, cond bool) {
	if name == "" {
		return
	}
	if !cond && m.vars != nil && m.vars.vars != nil {
		delete(m.vars.vars, name)
	}
	m.vars.setVar(name, val, ok, cond)
}

func (m *miscWalker) mergeEvalPass(code string, cond bool) {
	if code == "" {
		return
	}
	if left := time.Until(m.deadline).Microseconds(); left > 0 {
		mergeDecodedEvalCollector(m.lang, m.src, code, cond, m.depth, uint64(left), &m.col)
	}
}

func (m *miscWalker) argStr(args [][]miscTok, idx int) (string, bool) {
	if idx < 0 || idx >= len(args) {
		return "", false
	}
	return m.evalExpr(args[idx])
}

func (m *miscWalker) emitShell(cmd string, cond bool, line int) {
	if strings.TrimSpace(cmd) != "" {
		m.col.addOp(effects.CodeOp{Kind: effects.CodeOpShell, Shell: cmd, Cond: cond, Line: line})
	}
}

func (m *miscWalker) emitReadOrHTTP(p string, cond bool, line int) {
	if p == "" {
		return
	}
	if miscIsHTTPURL(p) {
		m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: p, Cond: cond, Line: line})
	} else {
		m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: p, Cond: cond, Line: line})
	}
}

func (m *miscWalker) dispatchPHPCall(low string, args [][]miscTok, cond bool, line int) {
	switch low {
	case "system", "exec", "shell_exec", "passthru", "popen", "proc_open":
		if cmd, ok := m.argStr(args, 0); ok {
			m.emitShell(cmd, cond, line)
		}
	case "pcntl_exec":
		if prog, ok := m.argStr(args, 0); ok && prog != "" {
			argv := []string{prog}
			if len(args) >= 2 {
				if extra, eok := m.evalPHPList(args[1]); eok {
					argv = append(argv, extra...)
				}
			}
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
		}
	case "file_get_contents", "readfile", "file":
		if p, ok := m.argStr(args, 0); ok {
			m.emitReadOrHTTP(p, cond, line)
		}
	case "fopen":
		if p, pok := m.argStr(args, 0); pok && p != "" {
			if miscIsHTTPURL(p) {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: p, Cond: cond, Line: line})
			} else if mode, mok := m.argStr(args, 1); mok {
				m.col.addOp(effects.CodeOp{Kind: miscOpenKind(mode), Path: p, Cond: cond, Line: line})
			}
		}
	case "file_put_contents":
		if p, ok := m.argStr(args, 0); ok && p != "" && len(args) >= 2 {
			kind := effects.CodeOpFileWrite
			if len(args) >= 3 {
				for _, ft := range args[2] {
					if ft.kind == mtIdent && strings.EqualFold(ft.text, "FILE_APPEND") {
						kind = effects.CodeOpFileAppend
					}
				}
			}
			data, _ := m.argStr(args, 1)
			m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Data: sanitizeWriteData(data), Cond: cond, Line: line})
		}
	case "copy":
		if src, ok := m.argStr(args, 0); ok && src != "" {
			m.emitReadOrHTTP(src, cond, line)
		}
		if dst, ok := m.argStr(args, 1); ok && dst != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
		}
	case "rename":
		if old, ok := m.argStr(args, 0); ok && old != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: old, Cond: cond, Line: line})
		}
		if dst, ok := m.argStr(args, 1); ok && dst != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
		}
	case "unlink":
		if p, ok := m.argStr(args, 0); ok && p != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: line})
		}
	case "curl_init":
		if u, ok := m.argStr(args, 0); ok && u != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
	case "fsockopen":
		if host, ok := m.argStr(args, 0); ok && host != "" {
			if port, ok := m.argStr(args, 1); ok && port != "" {
				host = net.JoinHostPort(host, port)
			}
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host, Cond: cond, Line: line})
		}
	case "stream_socket_client":
		if addr, ok := m.argStr(args, 0); ok && addr != "" {
			host := strings.TrimSpace(addr)
			if idx := strings.Index(host, "://"); idx >= 0 {
				host = host[idx+3:]
			}
			host = strings.TrimRight(host, "/")
			if host != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host, Cond: cond, Line: line})
			}
		}
	case "eval":
		m.col.addDynamic(effects.DynamicEval, "eval", line)
		if code, ok := m.argStr(args, 0); ok && code != "" {
			m.mergeEvalPass(code, cond)
		}
	}
}

func (m *miscWalker) walkPHP() {
	var bc miscBraceCond
	var invalidateAt map[int][]string
	for i, toks := 0, m.toks; i < len(toks); i++ {
		if m.limited || !m.spend(1) {
			return
		}
		for _, v := range invalidateAt[i] {
			m.assign(v, "", false, false)
		}
		t := toks[i]
		if t.kind == mtBacktick {
			if !t.interp {
				m.emitShell(t.text, bc.depth > 0, t.line)
			}
			continue
		}
		if t.kind == mtPunct {
			bc.brace(t.text)
			continue
		}
		if t.kind != mtIdent {
			continue
		}
		low := strings.ToLower(t.text)
		switch low {
		case "if", "elseif", "else", "for", "while", "do", "switch", "try", "catch", "function":
			bc.pending = true
			continue
		case "foreach":
			bc.pending = true
			if i+1 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "(" {
				if _, cl := m.splitArgs(toks, i+1); cl > i+1 {
					depth, seenAs := 0, false
					for j := i + 2; j < cl; j++ {
						if toks[j].kind == mtPunct {
							switch toks[j].text {
							case "(", "[", "{":
								depth++
							case ")", "]", "}":
								if depth > 0 {
									depth--
								}
							}
							continue
						}
						if toks[j].kind != mtIdent {
							continue
						}
						if !seenAs && depth == 0 && strings.EqualFold(toks[j].text, "as") {
							seenAs = true
							continue
						}
						if seenAs && strings.HasPrefix(toks[j].text, "$") {
							if invalidateAt == nil {
								invalidateAt = make(map[int][]string)
							}
							invalidateAt[cl] = append(invalidateAt[cl], toks[j].text)
						}
					}
				}
			}
			continue
		}
		if i > 0 && ((toks[i-1].kind == mtPunct && (toks[i-1].text == "->" || toks[i-1].text == "::")) ||
			(toks[i-1].kind == mtIdent && strings.EqualFold(toks[i-1].text, "function"))) {
			continue
		}
		if strings.HasPrefix(t.text, "$") && i+1 < len(toks) && toks[i+1].kind == mtPunct {
			switch toks[i+1].text {
			case "=":
				val, ok := m.evalExpr(toks[i+2 : m.findStmtEnd(i+2)])
				m.assign(t.text, val, ok, bc.depth > 0)
				continue
			case ".=":
				rhs, rok := m.evalExpr(toks[i+2 : m.findStmtEnd(i+2)])
				prev, pok := m.vars.lookupSingle(t.text)
				if pok && rok && len(prev)+len(rhs) <= MaxBodyBytes {
					m.assign(t.text, prev+rhs, true, bc.depth > 0)
				} else {
					m.assign(t.text, "", false, bc.depth > 0)
				}
				continue
			}
		}
		if i+1 >= len(toks) || toks[i+1].kind != mtPunct || toks[i+1].text != "(" {
			continue
		}
		args, cl := m.splitArgs(toks, i+1)
		if cl < 0 {
			continue
		}
		cond := bc.depth > 0
		if strings.HasPrefix(t.text, "$") {
			if resolved, ok := m.vars.lookupSingle(t.text); ok && resolved != "" {
				m.dispatchPHPCall(strings.TrimPrefix(strings.ToLower(resolved), `\`), args, cond, t.line)
			}
			continue
		}
		if low == "call_user_func" {
			if fn, ok := m.argStr(args, 0); ok && fn != "" {
				m.dispatchPHPCall(strings.TrimPrefix(strings.ToLower(fn), `\`), args[1:], cond, t.line)
			}
			continue
		}
		m.dispatchPHPCall(low, args, cond, t.line)
	}
}

func (m *miscWalker) walkLua() {
	condDepth := 0
	aliases := make(map[string]string)
	for i, toks := 0, m.toks; i < len(toks); i++ {
		if m.limited || !m.spend(1) {
			return
		}
		t := toks[i]
		if t.kind != mtIdent {
			continue
		}
		switch t.text {
		case "if", "while", "repeat", "function":
			condDepth++
			continue
		case "for":
			condDepth++
			for j := i + 1; j < len(toks) && j < i+10; j++ {
				if toks[j].kind == mtPunct && toks[j].text == "=" {
					break
				}
				if toks[j].kind == mtIdent {
					if toks[j].text == "in" || toks[j].text == "do" {
						break
					}
					m.assign(toks[j].text, "", false, false)
					delete(aliases, toks[j].text)
				}
			}
			continue
		case "end", "until":
			if condDepth > 0 {
				condDepth--
			}
			continue
		case "local":
			continue
		}
		if i+1 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "=" {
			// Check direct function/module alias (e.g. local e = os.execute).
			if i+4 < len(toks) && toks[i+2].kind == mtIdent && toks[i+3].kind == mtPunct && toks[i+3].text == "." && toks[i+4].kind == mtIdent &&
				(i+5 >= len(toks) || (toks[i+5].kind != mtString && (toks[i+5].kind != mtPunct || toks[i+5].text != "("))) {
				base := toks[i+2].text
				if mapped, ok := aliases[base]; ok {
					base = mapped
				}
				if base == "os" || base == "io" {
					if condDepth == 0 {
						aliases[t.text] = base + "." + toks[i+4].text
					} else {
						delete(aliases, t.text)
					}
					m.assign(t.text, "", false, condDepth > 0)
					i += 4
					continue
				}
			}
			if i+2 < len(toks) && toks[i+2].kind == mtIdent &&
				(i+3 >= len(toks) || (toks[i+3].kind != mtString && (toks[i+3].kind != mtPunct || (toks[i+3].text != "(" && toks[i+3].text != ".")))) {
				target := toks[i+2].text
				if mapped, ok := aliases[target]; ok {
					target = mapped
				}
				switch target {
				case "os", "io", "load", "loadstring", "dofile", "os.execute", "io.popen", "io.open", "io.lines", "os.remove":
					if condDepth == 0 {
						aliases[t.text] = target
					} else {
						delete(aliases, t.text)
					}
					m.assign(t.text, "", false, condDepth > 0)
					i += 2
					continue
				}
			}
			delete(aliases, t.text)
			end := i + 2
			for end < len(toks) && (toks[end].kind != mtPunct || toks[end].text != ";") {
				if toks[end].kind == mtIdent {
					if end+1 < len(toks) && toks[end+1].kind == mtPunct && toks[end+1].text == "=" {
						break
					}
					switch toks[end].text {
					case "local", "if", "then", "else", "elseif", "end", "for", "while", "do", "return", "function", "os", "io", "load", "loadstring", "dofile":
						goto doneLua
					}
				}
				end++
			}
		doneLua:
			val, ok := m.evalExpr(toks[i+2 : end])
			m.assign(t.text, val, ok, condDepth > 0)
			continue
		}
		fn, callIdx := t.text, i+1
		if i+2 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "." && toks[i+2].kind == mtIdent {
			base := t.text
			if mapped, ok := aliases[base]; ok {
				base = mapped
			}
			fn, callIdx = base+"."+toks[i+2].text, i+3
		} else if mapped, ok := aliases[t.text]; ok {
			fn = mapped
		}
		if callIdx >= len(toks) {
			continue
		}
		var args [][]miscTok
		if toks[callIdx].kind == mtPunct && toks[callIdx].text == "(" {
			var cl int
			if args, cl = m.splitArgs(toks, callIdx); cl < 0 {
				continue
			}
		} else if toks[callIdx].kind == mtString {
			args = [][]miscTok{{toks[callIdx]}}
		} else {
			continue
		}
		cond := condDepth > 0
		switch fn {
		case "os.execute", "io.popen":
			if cmd, ok := m.argStr(args, 0); ok {
				m.emitShell(cmd, cond, t.line)
			}
		case "io.open":
			if p, ok := m.argStr(args, 0); ok && p != "" {
				kind := effects.CodeOpFileRead
				if len(args) >= 2 {
					mode, mok := m.argStr(args, 1)
					if !mok {
						continue
					}
					kind = miscOpenKind(mode)
				}
				m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Cond: cond, Line: t.line})
			}
		case "io.lines":
			if p, ok := m.argStr(args, 0); ok && p != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: p, Cond: cond, Line: t.line})
			}
		case "os.remove":
			if p, ok := m.argStr(args, 0); ok && p != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: t.line})
			}
		case "load", "loadstring", "dofile":
			m.col.addDynamic(effects.DynamicEval, fn, t.line)
			if code, ok := m.argStr(args, 0); ok && code != "" {
				if fn == "dofile" {
					m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: code, Cond: cond, Line: t.line})
				} else {
					m.mergeEvalPass(code, cond)
				}
			}
		}
	}
}

func (m *miscWalker) dispatchRCall(fn string, rawArgs [][]miscTok, cond bool, line int) {
	pos, named := miscParseRArgs(rawArgs)
	argAt := func(idx int, key string) []miscTok {
		if v, ok := named[key]; ok {
			return v
		}
		if idx >= 0 && idx < len(pos) {
			return pos[idx]
		}
		return nil
	}
	switch fn {
	case "system", "pipe":
		if cmd, ok := m.evalExpr(argAt(0, "command")); ok {
			m.emitShell(cmd, cond, line)
		}
	case "system2":
		if cmd, ok := m.evalExpr(argAt(0, "command")); ok && cmd != "" {
			argv := []string{cmd}
			if aExpr := argAt(1, "args"); len(aExpr) > 0 {
				extra, ok := m.evalRVec(aExpr)
				if !ok {
					return
				}
				argv = append(argv, extra...)
			}
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
		}
	case "readLines", "read.csv", "readChar":
		key := "con"
		if fn == "read.csv" {
			key = "file"
		}
		if p, ok := m.evalExpr(argAt(0, key)); ok {
			m.emitReadOrHTTP(p, cond, line)
		}
	case "file":
		if p, ok := m.evalExpr(argAt(0, "description")); ok && p != "" {
			if miscIsHTTPURL(p) {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: p, Cond: cond, Line: line})
			} else {
				kind := effects.CodeOpFileRead
				if oe := argAt(1, "open"); len(oe) > 0 {
					mode, mok := m.evalExpr(oe)
					if !mok {
						return
					}
					kind = miscOpenKind(mode)
				}
				m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Cond: cond, Line: line})
			}
		}
	case "writeLines":
		if p, ok := m.evalExpr(argAt(1, "con")); ok && p != "" {
			data, _ := m.evalExpr(argAt(0, "text"))
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Data: sanitizeWriteData(data), Cond: cond, Line: line})
		}
	case "cat":
		if p, ok := m.evalExpr(named["file"]); ok && p != "" {
			kind := effects.CodeOpFileWrite
			if app := named["append"]; len(app) == 1 && (app[0].text == "TRUE" || app[0].text == "T") {
				kind = effects.CodeOpFileAppend
			}
			parts, allOK := make([]string, 0, len(pos)), len(pos) > 0
			for _, pe := range pos {
				if s, ok := m.evalExpr(pe); ok {
					parts = append(parts, s)
				} else {
					allOK = false
					break
				}
			}
			var data string
			if allOK {
				sep := " "
				if sv, ok := m.evalExpr(named["sep"]); ok {
					sep = sv
				}
				data = sanitizeWriteData(strings.Join(parts, sep))
			}
			m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Data: data, Cond: cond, Line: line})
		}
	case "file.copy":
		if srcs, ok := m.evalRVec(argAt(0, "from")); ok {
			for _, p := range srcs {
				if p != "" {
					m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: p, Cond: cond, Line: line})
				}
			}
		}
		if dsts, ok := m.evalRVec(argAt(1, "to")); ok {
			for _, p := range dsts {
				if p != "" {
					m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Cond: cond, Line: line})
				}
			}
		}
	case "file.remove", "unlink":
		if paths, ok := m.evalRVec(argAt(0, "x")); ok {
			for _, p := range paths {
				if p != "" {
					m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: line})
				}
			}
		}
	case "download.file":
		if u, ok := m.evalExpr(argAt(0, "url")); ok && u != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
		if dst, ok := m.evalExpr(argAt(1, "destfile")); ok && dst != "" {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
		}
	case "eval":
		m.col.addDynamic(effects.DynamicEval, "eval", line)
		if ea := argAt(0, "expr"); len(ea) > 0 {
			var code string
			var ok bool
			if ea[0].kind == mtIdent && ea[0].text == "parse" && len(ea) >= 3 && ea[1].kind == mtPunct && ea[1].text == "(" {
				if pArgs, pCl := m.splitArgs(ea, 1); pCl == len(ea)-1 {
					_, pNamed := miscParseRArgs(pArgs)
					code, ok = m.evalExpr(pNamed["text"])
				}
			} else {
				code, ok = m.evalExpr(ea)
			}
			if ok && code != "" {
				m.mergeEvalPass(code, cond)
			}
		}
	}
}

func (m *miscWalker) walkR() {
	var bc miscBraceCond
	var invalidateAt map[int][]string
	for i, toks := 0, m.toks; i < len(toks); i++ {
		if m.limited || !m.spend(1) {
			return
		}
		for _, v := range invalidateAt[i] {
			m.assign(v, "", false, false)
		}
		t := toks[i]
		if t.kind == mtPunct {
			bc.brace(t.text)
			continue
		}
		if t.kind != mtIdent {
			continue
		}
		switch t.text {
		case "if", "else", "while", "repeat", "function":
			bc.pending = true
			continue
		case "for":
			bc.pending = true
			if i+3 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "(" &&
				toks[i+2].kind == mtIdent && toks[i+3].kind == mtIdent && toks[i+3].text == "in" {
				if _, cl := m.splitArgs(toks, i+1); cl > i+3 {
					if invalidateAt == nil {
						invalidateAt = make(map[int][]string)
					}
					invalidateAt[cl] = append(invalidateAt[cl], toks[i+2].text)
				} else {
					m.assign(toks[i+2].text, "", false, false)
				}
			}
			continue
		}
		if i+1 < len(toks) && toks[i+1].kind == mtPunct && (toks[i+1].text == "<-" || toks[i+1].text == "=") {
			if toks[i+1].text == "=" && i > 0 && toks[i-1].kind == mtPunct && (toks[i-1].text == "(" || toks[i-1].text == ",") {
				continue
			}
			end := m.findStmtEnd(i + 2)
			for j := i + 2; j < end; j++ {
				if toks[j].line > t.line && j > i+2 {
					end = j
					break
				}
			}
			val, ok := m.evalExpr(toks[i+2 : end])
			m.assign(t.text, val, ok, bc.depth > 0)
			continue
		}
		if i+1 >= len(toks) || toks[i+1].kind != mtPunct || toks[i+1].text != "(" {
			continue
		}
		rawArgs, cl := m.splitArgs(toks, i+1)
		if cl < 0 {
			continue
		}
		cond := bc.depth > 0
		if t.text == "do.call" {
			pos, named := miscParseRArgs(rawArgs)
			var whatExpr, listExpr []miscTok
			if v, ok := named["what"]; ok {
				whatExpr = v
			} else if len(pos) > 0 {
				whatExpr = pos[0]
			}
			if v, ok := named["args"]; ok {
				listExpr = v
			} else if len(pos) > 1 {
				listExpr = pos[1]
			}
			what, ok := m.evalExpr(whatExpr)
			if !ok && len(whatExpr) == 1 && whatExpr[0].kind == mtIdent {
				what, ok = whatExpr[0].text, true
			}
			if ok && what != "" && what != "do.call" && len(listExpr) >= 3 && listExpr[0].kind == mtIdent &&
				(listExpr[0].text == "list" || listExpr[0].text == "c") && listExpr[1].kind == mtPunct && listExpr[1].text == "(" {
				if innerArgs, icl := m.splitArgs(listExpr, 1); icl == len(listExpr)-1 {
					m.dispatchRCall(what, innerArgs, cond, t.line)
				}
			}
			continue
		}
		m.dispatchRCall(t.text, rawArgs, cond, t.line)
	}
}

func (m *miscWalker) walkAwk() {
	var bc miscBraceCond
	emit := func(op, target, data string, cond bool, line int) {
		if target == "" {
			return
		}
		if hp, ok := parseAwkInetHost(target); ok {
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: hp, Cond: cond, Line: line})
			return
		}
		switch op {
		case "|", "|&":
			m.emitShell(target, cond, line)
		case ">>":
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileAppend, Path: target, Data: sanitizeWriteData(data), Cond: cond, Line: line})
		case ">":
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: target, Data: sanitizeWriteData(data), Cond: cond, Line: line})
		case "<":
			m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: target, Cond: cond, Line: line})
		}
	}
	for i, toks := 0, m.toks; i < len(toks); i++ {
		if m.limited || !m.spend(1) {
			return
		}
		t := toks[i]
		if t.kind == mtPunct {
			if t.text == "{" || t.text == "}" {
				bc.brace(t.text)
			} else if (t.text == "|" || t.text == "|&") && i+1 < len(toks) && toks[i+1].kind == mtIdent && toks[i+1].text == "getline" {
				s := i - 1
				for s >= 0 && toks[s].kind != mtNewline && (toks[s].kind != mtPunct || (toks[s].text != ";" && toks[s].text != "{" && toks[s].text != "(" && toks[s].text != "=")) {
					s--
				}
				if cmd, ok := m.evalExpr(toks[s+1 : i]); ok {
					emit(t.text, cmd, "", bc.depth > 0, t.line)
				}
			}
			continue
		}
		if t.kind != mtIdent {
			continue
		}
		switch t.text {
		case "if", "else", "for", "while", "do", "function":
			bc.pending = true
		case "system":
			if i+1 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "(" {
				if args, cl := m.splitArgs(toks, i+1); cl >= 0 {
					if cmd, ok := m.argStr(args, 0); ok {
						m.emitShell(cmd, bc.depth > 0, t.line)
					}
				}
			}
		case "getline":
			j := i + 1
			if j < len(toks) && toks[j].kind == mtIdent {
				j++
			}
			if j < len(toks) && toks[j].kind == mtPunct && toks[j].text == "<" {
				if target, ok := m.evalExpr(toks[j+1 : m.findStmtEnd(j+1)]); ok {
					emit("<", target, "", bc.depth > 0, t.line)
				}
			}
		case "print", "printf":
			end, pDepth := m.findStmtEnd(i+1), 0
			for j := i + 1; j < end; j++ {
				if toks[j].kind != mtPunct {
					continue
				}
				switch toks[j].text {
				case "(", "[":
					pDepth++
				case ")", "]":
					if pDepth > 0 {
						pDepth--
					}
				case ">", ">>", "|", "|&":
					if pDepth == 0 {
						if target, ok := m.evalExpr(toks[j+1 : end]); ok {
							data, _ := m.evalExpr(toks[i+1 : j])
							emit(toks[j].text, target, data, bc.depth > 0, t.line)
						}
						j = end
					}
				}
			}
			i = end - 1
		default:
			if !strings.HasPrefix(t.text, "$") && i+1 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "=" {
				val, ok := m.evalExpr(toks[i+2 : m.findStmtEnd(i+2)])
				m.assign(t.text, val, ok, bc.depth > 0)
			}
		}
	}
}
