// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

// ---- Pure Constant Folding & Type Inference ----

func (w *pwshWalker) evalSplatScalar(e psparse.Expr, scope *pwshScope) pwshSplatVal {
	var sv pwshSplatVal
	if s, ok := w.evalString(e, scope); ok {
		sv.str, sv.strOK = s, true
	}
	if b, ok := pwshEvalBool(e); ok {
		sv.boolV, sv.boolOK = b, true
	}
	return sv
}

func (w *pwshWalker) evalHashtable(ht *psparse.Hashtable, scope *pwshScope) (map[string]pwshSplatVal, bool) {
	if ht == nil {
		return nil, false
	}
	entries := make(map[string]pwshSplatVal, len(ht.Keys))
	for i, kExpr := range ht.Keys {
		// Keys must all be statically known (a dynamic key could override any parameter).
		kStr, ok := w.evalString(kExpr, scope)
		if !ok || kStr == "" {
			return nil, false
		}
		kNorm := strings.ToLower(kStr)
		if _, dup := entries[kNorm]; dup {
			return nil, false
		}
		var sv pwshSplatVal
		if i < len(ht.Values) && ht.Values[i] != nil {
			vExpr := ht.Values[i]
			sv = w.evalSplatScalar(vExpr, scope)
			if ss, ok := w.evalStringSlice(vExpr, scope); ok {
				sv.strs, sv.strsOK = ss, true
			}
			if pwshIsArrayExpr(vExpr) {
				for _, el := range pwshUnpackArgList(vExpr) {
					sv.elems = append(sv.elems, w.evalSplatScalar(el, scope))
				}
			}
		}
		entries[kNorm] = sv
	}
	return entries, true
}

func (w *pwshWalker) evalStmtString(st psparse.Statement, scope *pwshScope) (string, bool) {
	if st == nil {
		return "", false
	}
	switch s := st.(type) {
	case *psparse.ExprStatement:
		return w.evalString(s.Expr, scope)
	case *psparse.Pipeline:
		if len(s.Elements) != 1 || s.ChainRHS != nil {
			return "", false
		}
		switch el := s.Elements[0].(type) {
		case *psparse.ExprStatement:
			return w.evalString(el.Expr, scope)
		case *psparse.Command:
			return w.evalCommandString(el, scope)
		}
	case *psparse.Command:
		return w.evalCommandString(s, scope)
	}
	return "", false
}

func (w *pwshWalker) evalCommandString(cmd *psparse.Command, scope *pwshScope) (string, bool) {
	name, ok := pwshCommandName(cmd.Name)
	if !ok {
		return "", false
	}
	switch pwshNormCmdName(name) {
	case "join-path":
		return w.evalJoinPath(cmd, scope)
	case "new-object":
		typ, args, ok := w.parseNewObject(cmd, scope)
		if ok && typ == "uri" && len(args.exprs) == 1 {
			return w.evalString(args.exprs[0], scope)
		}
	}
	return "", false
}

func (w *pwshWalker) evalJoinPath(cmd *psparse.Command, scope *pwshScope) (string, bool) {
	bound := w.bindParams(pwshParamJoinPath, cmd.Elements, scope)
	if bound.hasUnresolvedSplat {
		return "", false
	}
	var parts []string
	posIdx := 0

	if pv, ok := bound.named["path"]; ok {
		s, ok := w.paramString(pv, scope)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
	} else if posIdx < len(bound.positional) {
		s, ok := w.evalString(bound.positional[posIdx], scope)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
		posIdx++
	}

	if pv, ok := bound.named["childpath"]; ok {
		s, ok := w.paramString(pv, scope)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
	} else if posIdx < len(bound.positional) {
		s, ok := w.evalString(bound.positional[posIdx], scope)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
		posIdx++
	}

	if pv, ok := bound.named["additionalchildpath"]; ok {
		ss, ok := w.paramStrings(pv, scope)
		if !ok {
			return "", false
		}
		parts = append(parts, ss...)
	}
	for ; posIdx < len(bound.positional); posIdx++ {
		ss, ok := w.evalStringSlice(bound.positional[posIdx], scope)
		if !ok {
			return "", false
		}
		parts = append(parts, ss...)
	}

	if len(parts) == 0 {
		return "", false
	}
	return pwshJoinPaths(parts, false), true
}

func (w *pwshWalker) evalString(e psparse.Expr, scope *pwshScope) (string, bool) {
	if e == nil {
		return "", false
	}
	switch x := e.(type) {
	case *psparse.StringLit:
		if x.Static {
			return x.Value, true
		}
		if len(x.Parts) == 0 {
			return "", false
		}
		var sb strings.Builder
		for _, pt := range x.Parts {
			if pt.Expr == nil {
				sb.WriteString(pt.Lit)
				continue
			}
			v, ok := w.evalString(pt.Expr, scope)
			if !ok {
				return "", false
			}
			sb.WriteString(v)
		}
		return sb.String(), true

	case *psparse.Number:
		if x.OK && x.Display != "" {
			return x.Display, true
		}
		if x.Text != "" {
			return x.Text, true
		}
		return "", false

	case *psparse.Variable:
		if x.Splat {
			return "", false
		}
		vScope := strings.ToLower(x.Scope)
		vName := strings.ToLower(x.Name)
		if vScope == "env" {
			if vName == "userprofile" || vName == "home" {
				if _, _, bound := scope.lookupString("env:" + vName); bound {
					return "", false
				}
				return w.homeDir(), true
			}
			return "", false
		}
		if vScope == "" || vScope == "local" || vScope == "script" || vScope == "global" {
			if val, ok, bound := scope.lookupString(vName); bound {
				return val, ok
			}
			if vScope == "" && vName == "home" {
				return w.homeDir(), true
			}
		}
		return "", false

	case *psparse.Paren:
		return w.evalStmtString(x.Inner, scope)

	case *psparse.SubExpr:
		if len(x.Statements) == 1 {
			return w.evalStmtString(x.Statements[0], scope)
		}
		return "", false

	case *psparse.Binary:
		if x.Op == "+" {
			lhs, ok1 := w.evalString(x.LHS, scope)
			rhs, ok2 := w.evalString(x.RHS, scope)
			if ok1 && ok2 {
				return lhs + rhs, true
			}
		}
		if strings.EqualFold(x.Op, "-join") {
			elems, ok1 := w.evalStringSlice(x.LHS, scope)
			sep, ok2 := w.evalString(x.RHS, scope)
			if ok1 && ok2 {
				return strings.Join(elems, sep), true
			}
		}
		return "", false

	case *psparse.Unary:
		if strings.EqualFold(x.Op, "-join") {
			if elems, ok := w.evalStringSlice(x.Operand, scope); ok {
				return strings.Join(elems, ""), true
			}
		}
		return "", false

	case *psparse.Convert:
		t := pwshNormType(x.Type)
		if t == "string" || t == "uri" || t == "io.fileinfo" || t == "io.directoryinfo" {
			return w.evalString(x.Operand, scope)
		}
		return "", false

	case *psparse.Index:
		if v, ok := x.Target.(*psparse.Variable); ok && v.Scope == "" && strings.EqualFold(v.Name, "args") {
			if idxStr, ok := w.evalString(x.Index, scope); ok {
				if idx, err := strconv.Atoi(idxStr); err == nil {
					return argWordStatic(w.src.Args, idx)
				}
			}
		}
		return "", false

	case *psparse.Invoke:
		if !x.Static {
			return pwshEvalBase64Decode(w, x, scope)
		}
		typ := pwshStaticTargetType(x.Target)
		method := strings.ToLower(x.Name)
		switch {
		case typ == "io.path" && method == "combine" && len(x.Args) > 0:
			var parts []string
			if len(x.Args) == 1 && pwshIsArrayExpr(x.Args[0]) {
				ss, ok := w.evalStringSlice(x.Args[0], scope)
				if !ok || len(ss) == 0 {
					return "", false
				}
				parts = ss
			} else {
				for _, a := range x.Args {
					s, ok := w.evalString(a, scope)
					if !ok {
						return "", false
					}
					parts = append(parts, s)
				}
			}
			return pwshJoinPaths(parts, true), true

		case typ == "environment" && method == "getfolderpath" && len(x.Args) >= 1:
			if w.isUserProfileArg(x.Args[0], scope) {
				return w.homeDir(), true
			}

		case typ == "uri" && method == "new" && len(x.Args) == 1:
			return w.evalString(x.Args[0], scope)
		}
	}
	return "", false
}

func (w *pwshWalker) evalStringSlice(e psparse.Expr, scope *pwshScope) ([]string, bool) {
	if e == nil {
		return nil, false
	}
	switch x := e.(type) {
	case *psparse.Paren:
		if es, ok := x.Inner.(*psparse.ExprStatement); ok {
			return w.evalStringSlice(es.Expr, scope)
		}
		if pl, ok := x.Inner.(*psparse.Pipeline); ok && len(pl.Elements) == 1 && pl.ChainRHS == nil {
			if es, ok := pl.Elements[0].(*psparse.ExprStatement); ok {
				return w.evalStringSlice(es.Expr, scope)
			}
		}
		if s, ok := w.evalStmtString(x.Inner, scope); ok {
			return []string{s}, true
		}
		return nil, false

	case *psparse.ArrayLit:
		var out []string
		for _, el := range x.Elements {
			ss, ok := w.evalStringSlice(el, scope)
			if !ok {
				return nil, false
			}
			out = append(out, ss...)
		}
		return out, true

	case *psparse.ArrayExpr:
		var out []string
		for _, st := range x.Statements {
			if es, ok := st.(*psparse.ExprStatement); ok {
				ss, ok := w.evalStringSlice(es.Expr, scope)
				if !ok {
					return nil, false
				}
				out = append(out, ss...)
				continue
			}
			if s, ok := w.evalStmtString(st, scope); ok {
				out = append(out, s)
				continue
			}
			return nil, false
		}
		return out, true
	}

	if s, ok := w.evalString(e, scope); ok {
		return []string{s}, true
	}
	return nil, false
}

func (w *pwshWalker) evalPort(e psparse.Expr, scope *pwshScope) (string, bool) {
	s, ok := w.evalString(e, scope)
	if !ok || !pwshIsValidPort(s) {
		return "", false
	}
	return s, true
}

func (w *pwshWalker) isUserProfileArg(e psparse.Expr, scope *pwshScope) bool {
	if mb, ok := e.(*psparse.Member); ok && mb.Static {
		t := pwshStaticTargetType(mb.Target)
		if (t == "environment+specialfolder" || strings.HasSuffix(t, "specialfolder")) &&
			strings.EqualFold(mb.Name, "userprofile") {
			return true
		}
	}
	if s, ok := w.evalString(e, scope); ok && strings.EqualFold(s, "userprofile") {
		return true
	}
	return false
}

func (w *pwshWalker) fileModeKind(e psparse.Expr, scope *pwshScope) effects.CodeOpKind {
	name := ""
	if mb, ok := e.(*psparse.Member); ok && mb.Static {
		name = strings.ToLower(mb.Name)
	} else if s, ok := w.evalString(e, scope); ok {
		name = strings.ToLower(s)
	}
	switch name {
	case "open":
		return effects.CodeOpFileRead
	case "append":
		return effects.CodeOpFileAppend
	case "create", "createnew", "truncate", "openorcreate":
		return effects.CodeOpFileWrite
	}
	return ""
}

// inferStmtType returns the normalized .NET object type produced by st when
// statically known (pure, emits no ops).
func (w *pwshWalker) inferStmtType(st psparse.Statement, scope *pwshScope) string {
	if st == nil {
		return ""
	}
	switch s := st.(type) {
	case *psparse.ExprStatement:
		return w.inferExprType(s.Expr, scope)
	case *psparse.Pipeline:
		if len(s.Elements) != 1 || s.ChainRHS != nil {
			return ""
		}
		switch el := s.Elements[0].(type) {
		case *psparse.ExprStatement:
			return w.inferExprType(el.Expr, scope)
		case *psparse.Command:
			return w.inferCommandType(el, scope)
		}
	case *psparse.Command:
		return w.inferCommandType(s, scope)
	}
	return ""
}

func (w *pwshWalker) inferCommandType(cmd *psparse.Command, scope *pwshScope) string {
	name, ok := pwshCommandName(cmd.Name)
	if !ok || pwshNormCmdName(name) != "new-object" {
		return ""
	}
	typ, _, ok := w.parseNewObject(cmd, scope)
	if !ok || !pwshIsTrackedObjType(typ) {
		return ""
	}
	return typ
}

func (w *pwshWalker) inferExprType(e psparse.Expr, scope *pwshScope) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *psparse.Paren:
		return w.inferStmtType(x.Inner, scope)
	case *psparse.SubExpr:
		if len(x.Statements) == 1 {
			return w.inferStmtType(x.Statements[0], scope)
		}
	case *psparse.Convert:
		t := pwshNormType(x.Type)
		if pwshIsTrackedObjType(t) {
			return t
		}
		return w.inferExprType(x.Operand, scope)
	case *psparse.Variable:
		if !x.Splat && (x.Scope == "" || strings.EqualFold(x.Scope, "local") || strings.EqualFold(x.Scope, "script")) {
			if typ, ok := scope.lookupObj(strings.ToLower(x.Name)); ok {
				return typ
			}
		}
	case *psparse.Invoke:
		if x.Static && strings.EqualFold(x.Name, "new") {
			typ := pwshStaticTargetType(x.Target)
			if pwshIsTrackedObjType(typ) {
				return typ
			}
		}
	}
	return ""
}

// ---- Pure Helper Functions ----

func pwshIsTrackedObjType(typ string) bool {
	switch typ {
	case "net.webclient", "net.http.httpclient", "net.sockets.tcpclient",
		"io.streamwriter", "io.streamreader":
		return true
	}
	return false
}

// pwshNormType normalizes a PowerShell/.NET type name to lowercase with the
// optional "System." prefix stripped and common PowerShell accelerators mapped.
func pwshNormType(name string) string {
	s := strings.TrimSpace(name)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimSpace(s)
	// Strip assembly qualification (e.g. "System.IO.File, mscorlib") outside generics.
	if !strings.Contains(s, "[") {
		if idx := strings.IndexByte(s, ','); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	s = strings.ToLower(s)
	s = strings.TrimPrefix(s, "system.")
	if s == "management.automation.scriptblock" {
		return "scriptblock"
	}
	return s
}

func pwshStaticTargetType(target psparse.Expr) string {
	target = pwshUnwrapParenExpr(target)
	if te, ok := target.(*psparse.TypeExpr); ok {
		return pwshNormType(te.Name)
	}
	return ""
}

func pwshUnwrapParenExpr(e psparse.Expr) psparse.Expr {
	for {
		p, ok := e.(*psparse.Paren)
		if !ok || p.Inner == nil {
			return e
		}
		switch inner := p.Inner.(type) {
		case *psparse.ExprStatement:
			e = inner.Expr
		case *psparse.Pipeline:
			if len(inner.Elements) == 1 && inner.ChainRHS == nil {
				if es, ok := inner.Elements[0].(*psparse.ExprStatement); ok {
					e = es.Expr
					continue
				}
			}
			return e
		default:
			return e
		}
	}
}

func pwshUnwrapHashtable(st psparse.Statement) *psparse.Hashtable {
	var e psparse.Expr
	switch s := st.(type) {
	case *psparse.ExprStatement:
		e = s.Expr
	case *psparse.Pipeline:
		if len(s.Elements) == 1 && s.ChainRHS == nil {
			if es, ok := s.Elements[0].(*psparse.ExprStatement); ok {
				e = es.Expr
			}
		}
	}
	if e == nil {
		return nil
	}
	e = pwshUnwrapParenExpr(e)
	if c, ok := e.(*psparse.Convert); ok {
		e = pwshUnwrapParenExpr(c.Operand)
	}
	ht, _ := e.(*psparse.Hashtable)
	return ht
}

func pwshRootVar(e psparse.Expr) *psparse.Variable {
	for e != nil {
		switch x := e.(type) {
		case *psparse.Variable:
			return x
		case *psparse.Convert:
			e = x.Operand
		case *psparse.Index:
			e = x.Target
		case *psparse.Member:
			e = x.Target
		case *psparse.Paren:
			if es, ok := x.Inner.(*psparse.ExprStatement); ok {
				e = es.Expr
			} else {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

func pwshCommandName(e psparse.Expr) (string, bool) {
	if sl, ok := e.(*psparse.StringLit); ok && sl.Static {
		return sl.Value, true
	}
	return "", false
}

// pwshNormCmdName lowercases a cmdlet name and strips known PowerShell module
// prefixes (e.g. Microsoft.PowerShell.Utility\Invoke-Expression).
func pwshNormCmdName(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	if idx := strings.LastIndexByte(low, '\\'); idx >= 0 {
		prefix := low[:idx]
		if strings.HasPrefix(prefix, "microsoft.powershell.") {
			low = low[idx+1:]
		}
	}
	return low
}

// pwshInterpreterFamily maps a native command name (with optional path, .exe,
// and version suffix) to its cross-interpreter family, or "" if not one.
func pwshInterpreterFamily(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.TrimSuffix(s, ".exe")
	switch s {
	case "tsx", "ts-node", "deno", "bun":
		return s
	}
	base := strings.TrimRight(s, "0123456789.")
	switch base {
	case "python", "pythonw", "pypy", "ipython", "py":
		return "python"
	case "node", "nodejs":
		return "node"
	case "ruby", "jruby", "truffleruby":
		return "ruby"
	case "perl":
		return "perl"
	}
	return ""
}

func pwshEvalBool(e psparse.Expr) (bool, bool) {
	e = pwshUnwrapParenExpr(e)
	if c, ok := e.(*psparse.Convert); ok && pwshNormType(c.Type) == "bool" {
		e = pwshUnwrapParenExpr(c.Operand)
	}
	switch x := e.(type) {
	case *psparse.Variable:
		if x.Scope == "" {
			if strings.EqualFold(x.Name, "true") {
				return true, true
			}
			if strings.EqualFold(x.Name, "false") {
				return false, true
			}
		}
	case *psparse.StringLit:
		if x.Static {
			if strings.EqualFold(x.Value, "true") || strings.EqualFold(x.Value, "$true") {
				return true, true
			}
			if strings.EqualFold(x.Value, "false") || strings.EqualFold(x.Value, "$false") {
				return false, true
			}
		}
	case *psparse.Number:
		if x.OK && x.Int {
			return x.Value != 0, true
		}
	}
	return false, false
}

func pwshIsArrayExpr(e psparse.Expr) bool {
	e = pwshUnwrapParenExpr(e)
	switch e.(type) {
	case *psparse.ArrayLit, *psparse.ArrayExpr:
		return true
	}
	return false
}

func pwshUnpackArgList(e psparse.Expr) []psparse.Expr {
	if e == nil {
		return nil
	}
	e = pwshUnwrapParenExpr(e)
	switch x := e.(type) {
	case *psparse.ArrayLit:
		return x.Elements
	case *psparse.ArrayExpr:
		var out []psparse.Expr
		for _, st := range x.Statements {
			if es, ok := st.(*psparse.ExprStatement); ok {
				out = append(out, pwshUnpackArgList(es.Expr)...)
			}
		}
		return out
	}
	return []psparse.Expr{e}
}

func pwshIsValidPort(s string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil && n > 0 && n <= 65535
}

func pwshFormatHostPort(host, port string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

func pwshIsRootedPath(p string) bool {
	if p == "" {
		return false
	}
	if p[0] == '/' || p[0] == '\\' {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

// pwshJoinPaths joins path parts using \ when the base uses Windows separators
// and / otherwise. When resetOnRooted is true (matching [IO.Path]::Combine), a
// rooted subsequent segment replaces earlier segments.
func pwshJoinPaths(parts []string, resetOnRooted bool) string {
	var kept []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		if resetOnRooted && len(kept) > 0 && pwshIsRootedPath(p) {
			kept = []string{p}
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return ""
	}
	sep := "/"
	if strings.Contains(kept[0], `\`) && !strings.Contains(kept[0], "/") {
		sep = `\`
	}
	res := kept[0]
	for _, p := range kept[1:] {
		left := strings.TrimRight(res, `/\`)
		right := strings.TrimLeft(p, `/\`)
		if left == "" {
			res = sep + right
		} else if right == "" {
			res = left
		} else {
			res = left + sep + right
		}
	}
	return res
}

// pwshSplitWinArgs splits a single Process.Start / Start-Process argument
// string into argv words, respecting double- and single-quoted spans.
func pwshSplitWinArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) && s[i+1] == '"' {
				cur.WriteByte('"')
				i++
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			inToken = true
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}
