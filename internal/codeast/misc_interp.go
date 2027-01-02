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

func extractMiscInterp(lang Language, src effects.CodeSource, timeoutMicros uint64) effects.CodeReading {
	return extractMiscInterpDepth(lang, src, timeoutMicros, 0)
}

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

func (m *miscWalker) walkPHP() {
	var bc miscBraceCond
	for i, toks := 0, m.toks; i < len(toks); i++ {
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
		case "if", "elseif", "else", "for", "foreach", "while", "do", "switch", "try", "catch", "function":
			bc.pending = true
			continue
		}
		if strings.HasPrefix(t.text, "$") && i+1 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "=" {
			val, ok := m.evalExpr(toks[i+2 : m.findStmtEnd(i+2)])
			m.vars.setVar(t.text, val, ok, bc.depth > 0)
			continue
		}
		if i+1 >= len(toks) || toks[i+1].kind != mtPunct || toks[i+1].text != "(" {
			continue
		}
		args, cl := miscSplitArgs(toks, i+1)
		if cl < 0 {
			continue
		}
		cond := bc.depth > 0
		switch low {
		case "system", "exec", "shell_exec", "passthru", "popen", "proc_open":
			if cmd, ok := m.argStr(args, 0); ok {
				m.emitShell(cmd, cond, t.line)
			}
		case "file_get_contents", "readfile":
			if p, ok := m.argStr(args, 0); ok {
				m.emitReadOrHTTP(p, cond, t.line)
			}
		case "fopen":
			if p, pok := m.argStr(args, 0); pok && p != "" {
				if miscIsHTTPURL(p) {
					m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: p, Cond: cond, Line: t.line})
				} else if mode, mok := m.argStr(args, 1); mok {
					m.col.addOp(effects.CodeOp{Kind: miscOpenKind(mode), Path: p, Cond: cond, Line: t.line})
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
				m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Data: sanitizeWriteData(data), Cond: cond, Line: t.line})
			}
		case "unlink":
			if p, ok := m.argStr(args, 0); ok && p != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: t.line})
			}
		case "curl_init":
			if u, ok := m.argStr(args, 0); ok && u != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: t.line})
			}
		case "fsockopen":
			if host, ok := m.argStr(args, 0); ok && host != "" {
				if port, ok := m.argStr(args, 1); ok && port != "" {
					host = net.JoinHostPort(host, port)
				}
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpNetConnect, Host: host, Cond: cond, Line: t.line})
			}
		case "eval":
			m.col.addDynamic(effects.DynamicEval, "eval", t.line)
			if code, ok := m.argStr(args, 0); ok && code != "" {
				m.mergeEvalPass(code, cond)
			}
		}
	}
}

func (m *miscWalker) walkLua() {
	condDepth := 0
	for i, toks := 0, m.toks; i < len(toks); i++ {
		t := toks[i]
		if t.kind != mtIdent {
			continue
		}
		switch t.text {
		case "if", "for", "while", "repeat", "function":
			condDepth++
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
			end := i + 2
			for end < len(toks) && !(toks[end].kind == mtPunct && toks[end].text == ";") {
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
			m.vars.setVar(t.text, val, ok, condDepth > 0)
			continue
		}
		fn, callIdx := t.text, i+1
		if i+2 < len(toks) && toks[i+1].kind == mtPunct && toks[i+1].text == "." && toks[i+2].kind == mtIdent {
			fn, callIdx = t.text+"."+toks[i+2].text, i+3
		}
		if callIdx >= len(toks) {
			continue
		}
		var args [][]miscTok
		if toks[callIdx].kind == mtPunct && toks[callIdx].text == "(" {
			var cl int
			if args, cl = miscSplitArgs(toks, callIdx); cl < 0 {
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

func (m *miscWalker) walkR() {
	var bc miscBraceCond
	for i, toks := 0, m.toks; i < len(toks); i++ {
		t := toks[i]
		if t.kind == mtPunct {
			bc.brace(t.text)
			continue
		}
		if t.kind != mtIdent {
			continue
		}
		switch t.text {
		case "if", "else", "for", "while", "repeat", "function":
			bc.pending = true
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
			m.vars.setVar(t.text, val, ok, bc.depth > 0)
			continue
		}
		if i+1 >= len(toks) || toks[i+1].kind != mtPunct || toks[i+1].text != "(" {
			continue
		}
		rawArgs, cl := miscSplitArgs(toks, i+1)
		if cl < 0 {
			continue
		}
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
		cond := bc.depth > 0
		switch t.text {
		case "system", "pipe":
			if cmd, ok := m.evalExpr(argAt(0, "command")); ok {
				m.emitShell(cmd, cond, t.line)
			}
		case "system2":
			if cmd, ok := m.evalExpr(argAt(0, "command")); ok && cmd != "" {
				argv := []string{cmd}
				if aExpr := argAt(1, "args"); len(aExpr) > 0 {
					extra, ok := m.evalRVec(aExpr)
					if !ok {
						continue
					}
					argv = append(argv, extra...)
				}
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: t.line})
			}
		case "readLines", "read.csv", "readChar":
			key := "con"
			if t.text == "read.csv" {
				key = "file"
			}
			if p, ok := m.evalExpr(argAt(0, key)); ok {
				m.emitReadOrHTTP(p, cond, t.line)
			}
		case "file":
			if p, ok := m.evalExpr(argAt(0, "description")); ok && p != "" {
				if miscIsHTTPURL(p) {
					m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: p, Cond: cond, Line: t.line})
				} else {
					kind := effects.CodeOpFileRead
					if oe := argAt(1, "open"); len(oe) > 0 {
						mode, mok := m.evalExpr(oe)
						if !mok {
							continue
						}
						kind = miscOpenKind(mode)
					}
					m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Cond: cond, Line: t.line})
				}
			}
		case "writeLines":
			if p, ok := m.evalExpr(argAt(1, "con")); ok && p != "" {
				data, _ := m.evalExpr(argAt(0, "text"))
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Data: sanitizeWriteData(data), Cond: cond, Line: t.line})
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
				m.col.addOp(effects.CodeOp{Kind: kind, Path: p, Data: data, Cond: cond, Line: t.line})
			}
		case "file.remove", "unlink":
			if paths, ok := m.evalRVec(argAt(0, "x")); ok {
				for _, p := range paths {
					if p != "" {
						m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: t.line})
					}
				}
			}
		case "download.file":
			if u, ok := m.evalExpr(argAt(0, "url")); ok && u != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: t.line})
			}
			if dst, ok := m.evalExpr(argAt(1, "destfile")); ok && dst != "" {
				m.col.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: t.line})
			}
		case "eval":
			m.col.addDynamic(effects.DynamicEval, "eval", t.line)
			if ea := argAt(0, "expr"); len(ea) > 0 {
				var code string
				var ok bool
				if ea[0].kind == mtIdent && ea[0].text == "parse" && len(ea) >= 3 && ea[1].kind == mtPunct && ea[1].text == "(" {
					if pArgs, pCl := miscSplitArgs(ea, 1); pCl == len(ea)-1 {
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
		t := toks[i]
		if t.kind == mtPunct {
			if t.text == "{" || t.text == "}" {
				bc.brace(t.text)
			} else if (t.text == "|" || t.text == "|&") && i+1 < len(toks) && toks[i+1].kind == mtIdent && toks[i+1].text == "getline" {
				s := i - 1
				for s >= 0 && toks[s].kind != mtNewline && !(toks[s].kind == mtPunct && (toks[s].text == ";" || toks[s].text == "{" || toks[s].text == "(" || toks[s].text == "=")) {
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
				if args, cl := miscSplitArgs(toks, i+1); cl >= 0 {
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
				m.vars.setVar(t.text, val, ok, bc.depth > 0)
			}
		}
	}
}
