// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

var (
	pwshSetAddContentParams = psparse.NewParameterTable("path literalpath,pspath,lp value filter include exclude encoding stream credential delimiter force! passthru! nonewline! asbytestream! raw! whatif,wi! confirm,cf! usetransaction,usetx!")
	pwshOutFileParams       = psparse.NewParameterTable("filepath literalpath,pspath,lp encoding inputobject width append! force! noclobber! nonewline! whatif! confirm,cf!")
	pwshWriteOutputParams   = psparse.NewParameterTable("inputobject noenumerate!")
)

const (
	pwshSCExeVerbs  = " query queryex start stop pause continue config create delete qc qdescription description failure sdset sdshow getdisplayname getkeyname enumdepend "
	pwshNullDevices = " nul nul: con con: conout$ prn prn: aux aux: "
)

// PowerShellDocumentFileWrites returns the files a PowerShell command writes
// with literal or expandable text that static analysis can read (here-strings,
// string literals piped to Set-Content/Out-File/Add-Content or redirected with
// > / >>, or [IO.File]::WriteAllText / AppendAllText).
func PowerShellDocumentFileWrites(command string) (writes []ShellFileWrite) {
	if command == "" || len(command) > MaxCommandBytes || !hasPowerShellFileWriteToken(command) {
		return nil
	}
	defer func() {
		if recover() != nil {
			writes = nil
		}
	}()
	script, ok := psparse.FromPwshparse(command, psparse.Options{Dialect: psparse.DialectPwsh7})
	if !ok || script == nil || script.HasSyntaxError() {
		return nil
	}
	ext := pwshWriteExtractor{seen: map[pwshWriteSeenKey]bool{}, budget: MaxCommandBytes}
	ext.walkStmts(script.Statements...)
	psparse.WalkInvokes(script, ext.handleInvoke)
	return ext.writes
}

func hasPowerShellFileWriteToken(command string) bool {
	if strings.ContainsRune(command, '>') {
		return true
	}
	lower := strings.ToLower(command)
	for _, tok := range []string{"set-content", "add-content", "out-file", "writealltext", "appendalltext", "writealllines", "appendalllines", "sc", "ac"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

type pwshWriteSeenKey struct {
	ext, text string
	expanded  bool
}
type pwshText struct {
	text         string
	expanded, ok bool
}
type pwshWriteExtractor struct {
	seen     map[pwshWriteSeenKey]bool
	budget   int
	budgeted bool
	writes   []ShellFileWrite
}

func (w *pwshWriteExtractor) addWrite(target string, content pwshText) {
	if w.budgeted || !content.ok || isPowerShellNullOrDevicePath(target) {
		return
	}
	key := pwshWriteSeenKey{strings.ToLower(path.Ext(strings.ReplaceAll(target, "\\", "/"))), content.text, content.expanded}
	if w.seen[key] {
		return
	}
	if len(content.text) > w.budget {
		w.budgeted = true
		return
	}
	w.seen[key], w.budget = true, w.budget-len(content.text)
	w.writes = append(w.writes, ShellFileWrite{Path: target, Text: content.text, Expanded: content.expanded})
}

func isPowerShellNullOrDevicePath(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	if lower == "" || strings.HasPrefix(lower, "/dev/") || strings.HasPrefix(lower, `\\.\`) {
		return true
	}
	norm := strings.ReplaceAll(lower, "\\", "/")
	return strings.Contains(pwshNullDevices, " "+norm[strings.LastIndexByte(norm, '/')+1:]+" ")
}

func (w *pwshWriteExtractor) walkStmts(stmts ...psparse.Statement) {
	for _, s := range stmts {
		if w.budgeted || s == nil {
			continue
		}
		switch v := s.(type) {
		case *psparse.Pipeline:
			w.walkPipeline(v)
		case *psparse.Assignment:
			w.walkExpr(v.LHS)
			w.walkStmts(v.RHS)
		case *psparse.Block:
			w.walkStmts(v.Conditions...)
			for _, b := range v.Bodies {
				if b != nil {
					w.walkStmts(b.Statements...)
				}
			}
		case *psparse.Command:
			w.walkPipeline(&psparse.Pipeline{Elements: []psparse.PipelineElement{v}})
		case *psparse.ExprStatement:
			w.walkExpr(v.Expr)
		}
	}
}

func (w *pwshWriteExtractor) walkPipeline(pl *psparse.Pipeline) {
	for p := pl; p != nil && !w.budgeted; p = p.ChainRHS {
		var piped pwshText
		for i, el := range p.Elements {
			switch e := el.(type) {
			case *psparse.ExprStatement:
				out := extractPWSHText(e.Expr, true)
				w.walkExpr(e.Expr)
				if i == 0 && w.handleRedirs(p.Redirs, out) {
					out = pwshText{}
				}
				piped = out
			case *psparse.Command:
				out := w.handleCommand(e, piped)
				w.walkExpr(e.Name)
				for _, cel := range e.Elements {
					if pm, ok := cel.(*psparse.Parameter); ok {
						w.walkExpr(pm.Colon)
					} else {
						w.walkExpr(pwshElemExpr(cel))
					}
				}
				if w.handleRedirs(e.Redirs, out) {
					out = pwshText{}
				}
				piped = out
			default:
				piped = pwshText{}
			}
		}
	}
}

func (w *pwshWriteExtractor) walkExpr(e psparse.Expr) {
	if w.budgeted || e == nil {
		return
	}
	switch v := e.(type) {
	case *psparse.ScriptBlockExpr:
		w.walkStmts(v.Statements...)
	case *psparse.SubExpr:
		w.walkStmts(v.Statements...)
	case *psparse.ArrayExpr:
		w.walkStmts(v.Statements...)
	case *psparse.Paren:
		w.walkStmts(v.Inner)
	case *psparse.Convert:
		w.walkExpr(v.Operand)
	case *psparse.Unary:
		w.walkExpr(v.Operand)
	case *psparse.Binary:
		w.walkExpr(v.LHS)
		w.walkExpr(v.RHS)
	case *psparse.ArrayLit:
		for _, el := range v.Elements {
			w.walkExpr(el)
		}
	case *psparse.Invoke:
		w.walkExpr(v.Target)
		for _, a := range v.Args {
			w.walkExpr(a)
		}
	case *psparse.StringLit:
		for _, pt := range v.Parts {
			w.walkExpr(pt.Expr)
		}
	}
}

func (w *pwshWriteExtractor) handleRedirs(redirs []*psparse.Redirection, out pwshText) (redirected bool) {
	for _, r := range redirs {
		if r != nil && r.Merge == "" && (r.Op == ">" || r.Op == ">>" || r.Op == "1>" || r.Op == "1>>" || r.Op == "*>" || r.Op == "*>>") {
			redirected = true
			if target, ok := extractPWSHPath(r.Target); ok {
				w.addWrite(target, out)
			}
		}
	}
	return redirected
}

func (w *pwshWriteExtractor) handleCommand(cmd *psparse.Command, piped pwshText) pwshText {
	name, ok := extractPWSHStatic(cmd.Name)
	if !ok {
		return pwshText{}
	}
	cmdName := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), `microsoft.powershell.management\`), `microsoft.powershell.utility\`)
	table := pwshSetAddContentParams
	switch cmdName {
	case "write-output", "echo", "write":
		table = pwshWriteOutputParams
	case "out-file":
		table = pwshOutFileParams
	case "set-content", "sc", "add-content", "ac":
	default:
		return pwshText{}
	}
	var paths, values, pos []psparse.Expr
	hasNamed, unknown, passThru := false, false, false
	for i := 0; i < len(cmd.Elements); i++ {
		if p, isParam := cmd.Elements[i].(*psparse.Parameter); isParam {
			hasNamed = true
			b, known := table.Bind(p.Name)
			if !known {
				if table == pwshWriteOutputParams {
					return pwshText{}
				}
				unknown = unknown || p.Colon == nil
				continue
			}
			if b.Switch {
				passThru = passThru || b.Name == "passthru"
				continue
			}
			val := p.Colon
			if val == nil && i+1 < len(cmd.Elements) {
				if next := pwshElemExpr(cmd.Elements[i+1]); next != nil {
					val, i = next, i+1
				}
			}
			if val != nil && (b.Name == "path" || b.Name == "filepath" || b.Name == "literalpath") {
				paths = append(paths, val)
			} else if val != nil && (b.Name == "value" || b.Name == "inputobject") {
				values = append(values, val)
			}
			continue
		}
		ex := pwshElemExpr(cmd.Elements[i])
		if v, isVar := ex.(*psparse.Variable); isVar && v.Splat {
			return pwshText{}
		}
		if !unknown && ex != nil {
			pos = append(pos, ex)
		}
	}
	if table == pwshWriteOutputParams {
		if exprs := append(values, pos...); len(exprs) > 0 {
			return extractPWSHJoined(exprs)
		}
		return piped
	}
	if cmdName == "sc" && !piped.ok && !hasNamed && len(pos) > 0 {
		if first, ok := extractPWSHStatic(pos[0]); ok && (strings.HasPrefix(first, `\\`) || strings.HasPrefix(first, "//") || strings.Contains(pwshSCExeVerbs, " "+strings.ToLower(first)+" ")) {
			return pwshText{}
		}
	}
	posIdx := 0
	if len(paths) == 0 && posIdx < len(pos) {
		paths, posIdx = append(paths, pos[posIdx]), posIdx+1
	}
	content := piped
	if len(values) > 0 {
		content = extractPWSHText(values[len(values)-1], true)
	} else if cmdName != "out-file" && posIdx < len(pos) {
		content = extractPWSHText(pos[posIdx], true)
	}
	for _, pe := range paths {
		for _, target := range extractPWSHPaths(pe) {
			w.addWrite(target, content)
		}
	}
	if passThru {
		return content
	}
	return pwshText{}
}

func (w *pwshWriteExtractor) handleInvoke(inv *psparse.Invoke) {
	te, ok := inv.Target.(*psparse.TypeExpr)
	if !inv.Static || len(inv.Args) < 2 || !ok {
		return
	}
	if t := strings.ToLower(strings.TrimSpace(te.Name)); t != "io.file" && t != "system.io.file" {
		return
	}
	if strings.Contains(" writealltext appendalltext writealltextasync appendalltextasync writealllines appendalllines writealllinesasync appendalllinesasync ", " "+strings.ToLower(inv.Name)+" ") {
		if target, ok := extractPWSHPath(inv.Args[0]); ok {
			w.addWrite(target, extractPWSHText(inv.Args[1], true))
		}
	}
}

func pwshElemExpr(el psparse.CommandElement) psparse.Expr {
	if a, ok := el.(*psparse.Arg); ok {
		return a.Value
	}
	ex, _ := el.(psparse.Expr)
	return ex
}

func unwrapPWSHParen(e psparse.Expr) psparse.Expr {
	for p, ok := e.(*psparse.Paren); ok; p, ok = e.(*psparse.Paren) {
		es, ok := p.Inner.(*psparse.ExprStatement)
		if !ok {
			break
		}
		e = es.Expr
	}
	return e
}

func extractPWSHStatic(e psparse.Expr) (string, bool) {
	if sl, ok := unwrapPWSHParen(e).(*psparse.StringLit); ok && sl.Static {
		return sl.Value, true
	}
	return "", false
}

func extractPWSHPath(e psparse.Expr) (string, bool) {
	s, ok := extractPWSHStatic(e)
	return s, ok && s != "" && !strings.ContainsAny(s, "\r\n\x00")
}

func extractPWSHPaths(e psparse.Expr) (out []string) {
	if s, ok := extractPWSHPath(e); ok {
		return []string{s}
	}
	switch v := unwrapPWSHParen(e).(type) {
	case *psparse.ArrayLit:
		for _, el := range v.Elements {
			out = append(out, extractPWSHPaths(el)...)
		}
	case *psparse.ArrayExpr:
		for _, st := range v.Statements {
			if es, ok := st.(*psparse.ExprStatement); ok {
				out = append(out, extractPWSHPaths(es.Expr)...)
			}
		}
	}
	return out
}

func extractPWSHText(e psparse.Expr, allowArray bool) pwshText {
	switch v := unwrapPWSHParen(e).(type) {
	case *psparse.StringLit:
		return extractPWSHStringLit(v)
	case *psparse.Convert:
		if strings.Contains(" string system.string string[] system.string[] object object[] ", " "+strings.ToLower(strings.TrimSpace(v.Type))+" ") {
			return extractPWSHText(v.Operand, allowArray)
		}
	case *psparse.Binary:
		if v.Op == "+" {
			if l, r := extractPWSHText(v.LHS, false), extractPWSHText(v.RHS, false); l.ok && r.ok {
				return pwshText{l.text + r.text, l.expanded || r.expanded, true}
			}
		}
	case *psparse.ArrayLit:
		if allowArray {
			return extractPWSHJoined(v.Elements)
		}
	case *psparse.ArrayExpr:
		if allowArray {
			var exprs []psparse.Expr
			for _, st := range v.Statements {
				if es, ok := st.(*psparse.ExprStatement); ok {
					exprs = append(exprs, es.Expr)
				} else {
					return pwshText{}
				}
			}
			return extractPWSHJoined(exprs)
		}
	}
	return pwshText{}
}

func extractPWSHJoined(exprs []psparse.Expr) pwshText {
	parts, expanded := make([]string, 0, len(exprs)), false
	for _, ex := range exprs {
		t := extractPWSHText(ex, true)
		if !t.ok {
			return pwshText{}
		}
		parts, expanded = append(parts, t.text), expanded || t.expanded
	}
	return pwshText{strings.Join(parts, "\n"), expanded, len(parts) > 0}
}

func extractPWSHStringLit(sl *psparse.StringLit) pwshText {
	if sl == nil {
		return pwshText{}
	}
	if sl.Static {
		return pwshText{text: sl.Value, ok: true}
	}
	var b strings.Builder
	expanded := false
	for _, pt := range sl.Parts {
		if pt.Expr == nil {
			b.WriteString(pt.Lit)
			continue
		}
		switch ex := pt.Expr.(type) {
		case *psparse.Variable:
			expanded = true
			if ex.Scope != "" {
				b.WriteString("$" + ex.Scope + ":" + ex.Name)
			} else {
				b.WriteString("$" + ex.Name)
			}
		case *psparse.StringLit:
			if sub := extractPWSHStringLit(ex); sub.ok {
				b.WriteString(sub.text)
				expanded = expanded || sub.expanded
			} else {
				return pwshText{}
			}
		default:
			return pwshText{}
		}
	}
	return pwshText{b.String(), true, expanded}
}
