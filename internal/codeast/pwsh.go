// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

func extractPowerShell(src effects.CodeSource) effects.CodeReading {
	return extractPowerShellDepth(src, parseTimeoutMicros, 0)
}

func extractPowerShellDepth(src effects.CodeSource, timeoutMicros uint64, depth int) effects.CodeReading {
	if stop := preflight([]byte(src.Code)); stop != StopNone {
		return effects.CodeReading{
			Language: LangPowerShell.String(),
			Complete: false,
			Stop:     mapStop(stop),
		}
	}

	sc, ok, panicked := pwshParseScript(src.Code)
	if panicked {
		return effects.CodeReading{
			Language: LangPowerShell.String(),
			Complete: false,
			Stop:     effects.CodeStopUnread,
		}
	}
	if !ok || sc == nil {
		return effects.CodeReading{
			Language: LangPowerShell.String(),
			Complete: false,
			Stop:     effects.CodeStopLimit,
		}
	}
	if sc.HasSyntaxError() {
		return effects.CodeReading{
			Language: LangPowerShell.String(),
			Complete: false,
			Stop:     effects.CodeStopSyntax,
		}
	}

	w := &pwshWalker{
		src:         src,
		out:         &opCollector{},
		deadline:    time.Now().Add(time.Duration(timeoutMicros) * time.Microsecond),
		decodeDepth: depth,
	}
	rootScope := newPwshScope(nil, true)
	w.walkStmts(sc.Statements, rootScope, false)

	return effects.CodeReading{
		Language: LangPowerShell.String(),
		Ops:      w.out.ops,
		Dynamic:  w.out.dynamic,
		Complete: true,
		Stop:     effects.CodeStopNone,
	}
}

func pwshParseScript(code string) (sc *psparse.Script, ok bool, panicked bool) {
	defer func() {
		if recover() != nil {
			sc, ok, panicked = nil, false, true
		}
	}()
	sc, ok = psparse.FromPwshparse(code, psparse.Options{Dialect: psparse.DialectPwsh7})
	return sc, ok, false
}

// pwshSplatVal holds the statically evaluated value of one entry in a splatted
// hashtable literal.
type pwshSplatVal struct {
	str    string
	strOK  bool
	boolV  bool
	boolOK bool
	strs   []string
	strsOK bool
	// elems holds per-element static values when the value is an array literal
	// with mixed types (e.g. ArgumentList = @('out.txt', $true)).
	elems []pwshSplatVal
}

type pwshSplatBinding struct {
	single  bool
	entries map[string]pwshSplatVal
}

type pwshObjBinding struct {
	single bool
	typ    string // normalized .NET type name
}

// pwshScope tracks single-assignment local string values, static hashtable
// splats, and .NET object instance types with case-insensitive PowerShell keys.
type pwshScope struct {
	parent      *pwshScope
	isFuncScope bool // true for script root / function / filter / script block
	strings     *constScope
	b64Vars     *constScope
	splats      map[string]*pwshSplatBinding
	objs        map[string]*pwshObjBinding
}

func newPwshScope(parent *pwshScope, isFuncScope bool) *pwshScope {
	var parentStr, parentB64 *constScope
	if parent != nil {
		parentStr = parent.strings
		parentB64 = parent.b64Vars
	}
	return &pwshScope{
		parent:      parent,
		isFuncScope: isFuncScope,
		strings:     newConstScope(parentStr),
		b64Vars:     newConstScope(parentB64),
	}
}

func (s *pwshScope) rootScope() *pwshScope {
	cur := s
	for cur.parent != nil {
		cur = cur.parent
	}
	return cur
}

func (s *pwshScope) hasLocalBinding(name string) bool {
	if s.strings != nil && s.strings.vars != nil {
		if _, ok := s.strings.vars[name]; ok {
			return true
		}
	}
	if s.splats != nil {
		if _, ok := s.splats[name]; ok {
			return true
		}
	}
	if s.objs != nil {
		if _, ok := s.objs[name]; ok {
			return true
		}
	}
	return false
}

func (s *pwshScope) invalidateLocal(name string) {
	if name == "" {
		return
	}
	s.strings.setVar(name, "", false, false)
	s.b64Vars.setVar(name, "", false, false)
	if s.splats == nil {
		s.splats = make(map[string]*pwshSplatBinding)
	}
	s.splats[name] = &pwshSplatBinding{single: false}
	if s.objs == nil {
		s.objs = make(map[string]*pwshObjBinding)
	}
	s.objs[name] = &pwshObjBinding{single: false}
}

func (s *pwshScope) propagateInvalidateUp(name string) {
	for cur := s; cur != nil && !cur.isFuncScope; cur = cur.parent {
		if cur.parent != nil {
			cur.parent.invalidateLocal(name)
		}
	}
}

func (s *pwshScope) invalidate(name string, varScope string) {
	if name == "" {
		return
	}
	s.invalidateLocal(name)
	s.propagateInvalidateUp(name)
	if varScope == "script" || varScope == "global" {
		s.rootScope().invalidateLocal(name)
	}
}

func (s *pwshScope) setString(name, val string, varScope string) {
	if name == "" {
		return
	}
	if varScope == "script" || varScope == "global" {
		// Cross-scope write: invalidate everywhere instead of trusting local order.
		s.invalidate(name, varScope)
		return
	}
	// If this variable already had a splat or object binding in this scope, it is a reassignment.
	if s.hasLocalBinding(name) && (s.strings.vars == nil || s.strings.vars[name] == nil) {
		s.invalidateLocal(name)
		s.propagateInvalidateUp(name)
		return
	}
	s.strings.setVar(name, val, true, false)
	if s.splats != nil {
		if b, ok := s.splats[name]; ok {
			b.single = false
			b.entries = nil
		}
	}
	if s.objs != nil {
		if b, ok := s.objs[name]; ok {
			b.single = false
			b.typ = ""
		}
	}
	s.propagateInvalidateUp(name)
}

func (s *pwshScope) setSplat(name string, entries map[string]pwshSplatVal, varScope string) {
	if name == "" {
		return
	}
	if varScope == "script" || varScope == "global" {
		s.invalidate(name, varScope)
		return
	}
	if s.splats == nil {
		s.splats = make(map[string]*pwshSplatBinding)
	}
	if s.hasLocalBinding(name) {
		s.invalidateLocal(name)
		s.propagateInvalidateUp(name)
		return
	}
	s.splats[name] = &pwshSplatBinding{single: true, entries: entries}
	s.propagateInvalidateUp(name)
}

func (s *pwshScope) setObj(name, typ string, varScope string) {
	if name == "" || typ == "" {
		return
	}
	if varScope == "script" || varScope == "global" {
		s.invalidate(name, varScope)
		return
	}
	if s.objs == nil {
		s.objs = make(map[string]*pwshObjBinding)
	}
	if s.hasLocalBinding(name) {
		s.invalidateLocal(name)
		s.propagateInvalidateUp(name)
		return
	}
	s.objs[name] = &pwshObjBinding{single: true, typ: typ}
	s.propagateInvalidateUp(name)
}

func (s *pwshScope) lookupString(name string) (val string, found bool, bound bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if !cur.hasLocalBinding(name) {
			continue
		}
		if cur.strings != nil && cur.strings.vars != nil {
			if b, ok := cur.strings.vars[name]; ok && b.single {
				return b.value, true, true
			}
		}
		return "", false, true
	}
	return "", false, false
}

// lookupSplat resolves name ONLY when assigned once in the same PowerShell
// scope (crossing non-scoping control-flow blocks like if/try/switch, but
// never crossing function/filter/scriptblock scope boundaries).
func (s *pwshScope) lookupSplat(name string) (*pwshSplatBinding, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.hasLocalBinding(name) {
			if cur.splats != nil {
				if b, ok := cur.splats[name]; ok && b.single {
					return b, true
				}
			}
			return nil, false
		}
		if cur.isFuncScope {
			break
		}
	}
	return nil, false
}

func (s *pwshScope) lookupObj(name string) (string, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.hasLocalBinding(name) {
			if cur.objs != nil {
				if b, ok := cur.objs[name]; ok && b.single {
					return b.typ, true
				}
			}
			return "", false
		}
	}
	return "", false
}

func (s *pwshScope) setB64(name, lit string, varScope string) {
	if name == "" {
		return
	}
	if varScope == "script" || varScope == "global" {
		s.invalidate(name, varScope)
		return
	}
	s.b64Vars.setVar(name, lit, true, false)
	s.propagateInvalidateUp(name)
}

func (s *pwshScope) lookupB64(name, varScope string) (string, bool) {
	if name == "" {
		return "", false
	}
	if varScope == "script" || varScope == "global" {
		return s.rootScope().b64Vars.lookupSingle(name)
	}
	return s.b64Vars.lookupSingle(name)
}

type pwshWalker struct {
	src         effects.CodeSource
	out         *opCollector
	deadline    time.Time
	decodeDepth int
}

func (w *pwshWalker) lineAt(n psparse.Node) int {
	if n == nil {
		return 1
	}
	pos, _ := n.Span()
	if pos < 0 {
		pos = 0
	}
	if pos > len(w.src.Code) {
		pos = len(w.src.Code)
	}
	return 1 + strings.Count(w.src.Code[:pos], "\n")
}

func (w *pwshWalker) homeDir() string {
	if !w.src.Foreign && w.src.Home != "" {
		return w.src.Home
	}
	return "~"
}

func (w *pwshWalker) expandCmdletPath(p string) string {
	if p == "" || w.src.Foreign || w.src.Home == "" {
		return p
	}
	if p == "~" {
		return w.src.Home
	}
	if strings.HasPrefix(p, "~/") {
		return strings.TrimRight(w.src.Home, `/\`) + "/" + p[2:]
	}
	if strings.HasPrefix(p, `~\`) {
		sep := "/"
		if strings.Contains(w.src.Home, `\`) {
			sep = `\`
		}
		return strings.TrimRight(w.src.Home, `/\`) + sep + p[2:]
	}
	return p
}

// ---- Statement walking ----

func (w *pwshWalker) walkStmts(stmts []psparse.Statement, scope *pwshScope, cond bool) {
	for _, st := range stmts {
		w.walkStmt(st, scope, cond)
	}
}

func (w *pwshWalker) walkStmt(st psparse.Statement, scope *pwshScope, cond bool) {
	if st == nil {
		return
	}
	switch s := st.(type) {
	case *psparse.Pipeline:
		w.walkPipeline(s, scope, cond)
	case *psparse.Command:
		w.walkCommand(s, nil, scope, cond)
	case *psparse.ExprStatement:
		w.walkExpr(s.Expr, scope, cond)
	case *psparse.Assignment:
		w.walkAssignment(s, scope, cond)
	case *psparse.Block:
		w.walkBlock(s, scope, cond)
	}
}

func (w *pwshWalker) walkPipeline(pl *psparse.Pipeline, scope *pwshScope, cond bool) {
	if pl == nil {
		return
	}
	var prev psparse.PipelineElement
	for i, el := range pl.Elements {
		switch e := el.(type) {
		case *psparse.Command:
			if i > 0 {
				w.walkCommand(e, prev, scope, cond)
			} else {
				w.walkCommand(e, nil, scope, cond)
			}
		case *psparse.ExprStatement:
			w.walkExpr(e.Expr, scope, cond)
		}
		prev = el
	}
	redirData := ""
	if len(pl.Elements) == 1 && len(pl.Redirs) > 0 {
		if es, ok := pl.Elements[0].(*psparse.ExprStatement); ok {
			if d, ok := w.evalString(es.Expr, scope); ok {
				redirData = sanitizeWriteData(d)
			}
		}
	}
	w.walkRedirs(pl.Redirs, redirData, scope, cond)
	if pl.ChainRHS != nil {
		branch := newPwshScope(scope, false)
		w.walkPipeline(pl.ChainRHS, branch, true)
	}
}

func (w *pwshWalker) walkRedirs(redirs []*psparse.Redirection, data string, scope *pwshScope, cond bool) {
	for _, r := range redirs {
		if r == nil || r.Merge != "" || r.Target == nil {
			continue
		}
		w.walkExpr(r.Target, scope, cond)
		if !strings.Contains(r.Op, ">") {
			continue
		}
		// Skip $null redirections (e.g. 2>$null, *>$null).
		if v, ok := r.Target.(*psparse.Variable); ok && v.Scope == "" && strings.EqualFold(v.Name, "null") {
			continue
		}
		target, ok := w.evalString(r.Target, scope)
		if !ok || target == "" {
			continue
		}
		kind := effects.CodeOpFileWrite
		if strings.HasSuffix(r.Op, ">>") {
			kind = effects.CodeOpFileAppend
		}
		w.out.addOp(effects.CodeOp{
			Kind: kind,
			Path: w.expandCmdletPath(target),
			Data: data,
			Cond: cond,
			Line: w.lineAt(r),
		})
	}
}

func (w *pwshWalker) walkAssignment(a *psparse.Assignment, scope *pwshScope, cond bool) {
	if a == nil {
		return
	}
	// Always walk RHS first for side effects (e.g. New-Object TcpClient(...),
	// DownloadString(...), etc.) before updating bindings.
	w.walkStmt(a.RHS, scope, cond)

	// Walk any index/member expressions on LHS for side effects.
	lhs := a.LHS
	castType := ""
	for {
		c, ok := lhs.(*psparse.Convert)
		if !ok {
			break
		}
		if castType == "" {
			castType = pwshNormType(c.Type)
		}
		lhs = c.Operand
	}

	switch l := lhs.(type) {
	case *psparse.Variable:
		if l.Splat {
			return
		}
		vScope := strings.ToLower(l.Scope)
		if vScope == "env" {
			// Record $env:USERPROFILE / $env:HOME mutation as invalidated.
			scope.invalidate("env:"+strings.ToLower(l.Name), "global")
			return
		}
		name := strings.ToLower(l.Name)
		if a.Op != "=" {
			scope.invalidate(name, vScope)
			return
		}
		// Check static hashtable literal for splatting (@params).
		if ht := pwshUnwrapHashtable(a.RHS); ht != nil {
			if entries, ok := w.evalHashtable(ht, scope); ok {
				scope.setSplat(name, entries, vScope)
				return
			}
			scope.invalidate(name, vScope)
			return
		}
		// Check .NET object construction (New-Object / [Type]::new()).
		if typ := w.inferStmtType(a.RHS, scope); typ != "" {
			scope.setObj(name, typ, vScope)
			return
		}
		if pwshIsTrackedObjType(castType) {
			scope.setObj(name, castType, vScope)
			return
		}
		// Check [Convert]::FromBase64String(lit) binding.
		if es, ok := a.RHS.(*psparse.ExprStatement); ok {
			if lit, ok := pwshFromBase64Arg(w, es.Expr, scope); ok {
				scope.setB64(name, lit, vScope)
				return
			}
		} else if pl, ok := a.RHS.(*psparse.Pipeline); ok && len(pl.Elements) == 1 && pl.ChainRHS == nil {
			if es, ok := pl.Elements[0].(*psparse.ExprStatement); ok {
				if lit, ok := pwshFromBase64Arg(w, es.Expr, scope); ok {
					scope.setB64(name, lit, vScope)
					return
				}
			}
		}
		// Check static string value.
		if val, ok := w.evalStmtString(a.RHS, scope); ok {
			scope.setString(name, val, vScope)
			return
		}
		scope.invalidate(name, vScope)

	case *psparse.Index:
		w.walkExpr(l.Target, scope, cond)
		w.walkExpr(l.Index, scope, cond)
		if root := pwshRootVar(l.Target); root != nil {
			scope.invalidate(strings.ToLower(root.Name), strings.ToLower(root.Scope))
		}

	case *psparse.Member:
		w.walkExpr(l.Target, scope, cond)
		if root := pwshRootVar(l.Target); root != nil {
			scope.invalidate(strings.ToLower(root.Name), strings.ToLower(root.Scope))
		}

	case *psparse.ArrayLit:
		for _, el := range l.Elements {
			w.walkExpr(el, scope, cond)
			if root := pwshRootVar(el); root != nil {
				scope.invalidate(strings.ToLower(root.Name), strings.ToLower(root.Scope))
			}
		}

	default:
		w.walkExpr(a.LHS, scope, cond)
	}
}

func (w *pwshWalker) walkBlock(b *psparse.Block, scope *pwshScope, cond bool) {
	if b == nil {
		return
	}
	kw := strings.ToLower(b.Keyword)
	switch kw {
	case "return", "throw", "exit", "break", "continue", "using":
		w.walkStmts(b.Conditions, scope, cond)
		for _, body := range b.Bodies {
			w.walkStmts(body.Statements, scope, cond)
		}
		return

	case "(group)", "begin", "process", "end", "clean":
		w.walkStmts(b.Conditions, scope, cond)
		for _, body := range b.Bodies {
			w.walkStmts(body.Statements, scope, cond)
		}
		return

	case "param":
		// Invalidate declared parameters (caller supplies values at runtime)
		// and walk default-value expressions conditionally.
		for _, c := range b.Conditions {
			if a, ok := c.(*psparse.Assignment); ok {
				if root := pwshRootVar(a.LHS); root != nil {
					scope.invalidate(strings.ToLower(root.Name), strings.ToLower(root.Scope))
				}
				w.walkStmt(a.RHS, newPwshScope(scope, false), true)
			} else if es, ok := c.(*psparse.ExprStatement); ok {
				if root := pwshRootVar(es.Expr); root != nil {
					scope.invalidate(strings.ToLower(root.Name), strings.ToLower(root.Scope))
				}
				w.walkExpr(es.Expr, scope, true)
			} else {
				w.walkStmt(c, newPwshScope(scope, false), true)
			}
		}
		return

	case "function", "filter", "workflow", "class":
		fnScope := newPwshScope(scope, true)
		w.walkStmts(b.Conditions, fnScope, true)
		for _, body := range b.Bodies {
			for _, p := range body.Params {
				fnScope.invalidateLocal(strings.ToLower(p.Name))
			}
			w.walkStmts(body.Statements, fnScope, true)
		}
		return

	case "if":
		for i, c := range b.Conditions {
			cCond := cond || i > 0
			if cCond {
				w.walkStmt(c, newPwshScope(scope, false), true)
			} else {
				w.walkStmt(c, scope, cond)
			}
		}
		for _, body := range b.Bodies {
			branch := newPwshScope(scope, false)
			w.walkStmts(body.Statements, branch, true)
		}
		return

	case "switch":
		for i, c := range b.Conditions {
			cCond := cond || i > 0
			if cCond {
				w.walkStmt(c, newPwshScope(scope, false), true)
			} else {
				w.walkStmt(c, scope, cond)
			}
		}
		for _, body := range b.Bodies {
			branch := newPwshScope(scope, false)
			w.walkStmts(body.Statements, branch, true)
		}
		return

	case "foreach":
		// Conditions[0] is the loop variable; Conditions[1:] is the iterable expression.
		if len(b.Conditions) > 0 {
			if es, ok := b.Conditions[0].(*psparse.ExprStatement); ok {
				if root := pwshRootVar(es.Expr); root != nil {
					scope.invalidate(strings.ToLower(root.Name), strings.ToLower(root.Scope))
				}
			}
			w.walkStmts(b.Conditions[1:], scope, cond)
		}
		w.invalidateLoopAssigned(b.Bodies, scope)
		for _, body := range b.Bodies {
			loopScope := newPwshScope(scope, false)
			w.walkStmts(body.Statements, loopScope, true)
		}
		return

	case "for", "while", "do":
		w.invalidateLoopAssigned(b.Bodies, scope)
		for _, c := range b.Conditions {
			for _, name := range pwshCollectAssignedVarsStmt(c) {
				scope.invalidate(name, "")
			}
			w.walkStmt(c, newPwshScope(scope, false), true)
		}
		for _, body := range b.Bodies {
			loopScope := newPwshScope(scope, false)
			w.walkStmts(body.Statements, loopScope, true)
		}
		return

	default:
		// try / catch / finally / trap / data / other control blocks.
		for _, c := range b.Conditions {
			w.walkStmt(c, newPwshScope(scope, false), true)
		}
		for _, body := range b.Bodies {
			branch := newPwshScope(scope, false)
			w.walkStmts(body.Statements, branch, true)
		}
	}
}

func (w *pwshWalker) invalidateLoopAssigned(bodies []*psparse.ScriptBlockExpr, scope *pwshScope) {
	for _, body := range bodies {
		for _, st := range body.Statements {
			for _, name := range pwshCollectAssignedVarsStmt(st) {
				if scope.hasLocalBinding(name) || pwshScopeHasAny(scope, name) {
					scope.invalidate(name, "")
				}
			}
		}
	}
}

func pwshScopeHasAny(s *pwshScope, name string) bool {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.hasLocalBinding(name) {
			return true
		}
	}
	return false
}

// pwshCollectAssignedVarsStmt finds variable names assigned or incremented
// inside st (stopping at nested function/scriptblock scope boundaries).
func pwshCollectAssignedVarsStmt(st psparse.Statement) []string {
	var out []string
	var walkS func(psparse.Statement)
	var walkE func(psparse.Expr)
	walkE = func(e psparse.Expr) {
		if e == nil {
			return
		}
		switch x := e.(type) {
		case *psparse.Unary:
			if x.Op == "++" || x.Op == "--" {
				if v := pwshRootVar(x.Operand); v != nil {
					out = append(out, strings.ToLower(v.Name))
				}
			}
			walkE(x.Operand)
		case *psparse.Paren:
			walkS(x.Inner)
		case *psparse.SubExpr:
			for _, s := range x.Statements {
				walkS(s)
			}
		case *psparse.ArrayExpr:
			for _, s := range x.Statements {
				walkS(s)
			}
		case *psparse.Binary:
			walkE(x.LHS)
			walkE(x.RHS)
		case *psparse.Invoke:
			walkE(x.Target)
			for _, a := range x.Args {
				walkE(a)
			}
		case *psparse.Member:
			walkE(x.Target)
		case *psparse.Index:
			walkE(x.Target)
			walkE(x.Index)
		case *psparse.Convert:
			walkE(x.Operand)
		}
	}
	walkS = func(s psparse.Statement) {
		if s == nil {
			return
		}
		switch x := s.(type) {
		case *psparse.Assignment:
			if v := pwshRootVar(x.LHS); v != nil {
				out = append(out, strings.ToLower(v.Name))
			}
			walkS(x.RHS)
		case *psparse.ExprStatement:
			walkE(x.Expr)
		case *psparse.Pipeline:
			for _, el := range x.Elements {
				switch pel := el.(type) {
				case *psparse.ExprStatement:
					walkE(pel.Expr)
				case *psparse.Command:
					for _, ce := range pel.Elements {
						switch c := ce.(type) {
						case *psparse.Arg:
							walkE(c.Value)
						case *psparse.Parameter:
							walkE(c.Colon)
						}
					}
				}
			}
			if x.ChainRHS != nil {
				walkS(x.ChainRHS)
			}
		case *psparse.Block:
			kw := strings.ToLower(x.Keyword)
			if kw == "function" || kw == "filter" || kw == "workflow" || kw == "class" {
				return
			}
			for _, c := range x.Conditions {
				walkS(c)
			}
			for _, body := range x.Bodies {
				for _, bs := range body.Statements {
					walkS(bs)
				}
			}
		}
	}
	walkS(st)
	return out
}
