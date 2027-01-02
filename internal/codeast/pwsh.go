// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

// Parameter tables for PowerShell cmdlets handled by the Pass 2 extractor.
// Built once via psparse.NewParameterTable so exact names, aliases, unique
// prefixes, and switch vs value distinctions match PowerShell semantics.
var (
	pwshParamGetContent = psparse.NewParameterTable(
		"path literalpath,pspath,lp readcount totalcount,first,head tail,last " +
			"filter include exclude delimiter,d encoding wait! raw! asbytestream! force! stream credential",
	)
	pwshParamSetContent = psparse.NewParameterTable(
		"path literalpath,pspath,lp value filter include exclude passthru! force! " +
			"encoding nobyteordermark! nonewline! stream asbytestream! credential whatif,wi! confirm,cf! usetransaction,usetx!",
	)
	pwshParamAddContent = psparse.NewParameterTable(
		"path literalpath,pspath,lp value filter include exclude passthru! force! " +
			"encoding nobyteordermark! nonewline! stream asbytestream! credential whatif,wi! confirm,cf! usetransaction,usetx!",
	)
	pwshParamOutFile = psparse.NewParameterTable(
		"filepath,path literalpath,pspath,lp encoding append! force! noclobber! width nonewline! " +
			"inputobject whatif,wi! confirm,cf!",
	)
	pwshParamRemoveItem = psparse.NewParameterTable(
		"path literalpath,pspath,lp filter include exclude recurse! force! stream credential " +
			"whatif,wi! confirm,cf! usetransaction,usetx!",
	)
	pwshParamCopyItem = psparse.NewParameterTable(
		"path literalpath,pspath,lp destination container! force! filter include exclude recurse! " +
			"passthru! credential fromsession tosession whatif,wi! confirm,cf! usetransaction,usetx!",
	)
	pwshParamMoveItem = psparse.NewParameterTable(
		"path literalpath,pspath,lp destination force! filter include exclude passthru! " +
			"credential whatif,wi! confirm,cf! usetransaction,usetx!",
	)
	pwshParamWebRequest = psparse.NewParameterTable(
		"uri method body headers contenttype outfile infile useragent timeoutsec proxy proxycredential " +
			"credential certificate certificatethumbprint sessionvariable websession maximumredirection " +
			"maximumretrycount retryintervalsec authentication token custommethod form responseheadersvariable " +
			"statuscodevariable transferencoding sslprotocol connectiontimeoutseconds operationtimeoutseconds " +
			"maximumfollowrellink httpversion resume! usebasicparsing! usedefaultcredentials! disablekeepalive! " +
			"passthru! preserveauthorizationonredirect! skipcertificatecheck! skipheadervalidation! " +
			"skiphttperrorcheck! allowunencryptedauthentication! followrellink! skiprelativeurlcheck!",
	)
	pwshParamStartProcess = psparse.NewParameterTable(
		"filepath argumentlist,args workingdirectory credential loaduserprofile! nonewwindow! passthru! " +
			"redirectstandarderror redirectstandardinput redirectstandardoutput windowstyle wait! " +
			"usenewenvironment! environment verb",
	)
	pwshParamNewObject = psparse.NewParameterTable(
		"typename argumentlist,args comobject strict! property",
	)
	pwshParamJoinPath = psparse.NewParameterTable(
		"path childpath additionalchildpath resolve! credential",
	)
	pwshParamAddType = psparse.NewParameterTable(
		"typedefinition memberdefinition name namespace usingnamespace path literalpath assemblyname " +
			"referencedassemblies outputassembly outputtype passthru! ignorewarnings! codedomprovider " +
			"language compileroptions compilerparameters",
	)
	pwshParamInvokeExpr = psparse.NewParameterTable("command")
)

func extractPowerShell(src effects.CodeSource) effects.CodeReading {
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
		src: src,
		out: &opCollector{},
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
	splats      map[string]*pwshSplatBinding
	objs        map[string]*pwshObjBinding
}

func newPwshScope(parent *pwshScope, isFuncScope bool) *pwshScope {
	var parentStr *constScope
	if parent != nil {
		parentStr = parent.strings
	}
	return &pwshScope{
		parent:      parent,
		isFuncScope: isFuncScope,
		strings:     newConstScope(parentStr),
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

type pwshWalker struct {
	src effects.CodeSource
	out *opCollector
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
	w.walkRedirs(pl.Redirs, scope, cond)
	if pl.ChainRHS != nil {
		branch := newPwshScope(scope, false)
		w.walkPipeline(pl.ChainRHS, branch, true)
	}
}

func (w *pwshWalker) walkRedirs(redirs []*psparse.Redirection, scope *pwshScope, cond bool) {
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

// ---- Expression walking ----

func (w *pwshWalker) walkExpr(e psparse.Expr, scope *pwshScope, cond bool) {
	if e == nil {
		return
	}
	switch x := e.(type) {
	case *psparse.StringLit:
		for _, pt := range x.Parts {
			if pt.Expr != nil {
				w.walkExpr(pt.Expr, scope, cond)
			}
		}
	case *psparse.ScriptBlockExpr:
		sbScope := newPwshScope(scope, true)
		for _, p := range x.Params {
			sbScope.invalidateLocal(strings.ToLower(p.Name))
		}
		w.walkStmts(x.Statements, sbScope, true)
	case *psparse.SubExpr:
		w.walkStmts(x.Statements, scope, cond)
	case *psparse.ArrayExpr:
		w.walkStmts(x.Statements, scope, cond)
	case *psparse.ArrayLit:
		for _, el := range x.Elements {
			w.walkExpr(el, scope, cond)
		}
	case *psparse.Hashtable:
		for i := range x.Keys {
			w.walkExpr(x.Keys[i], scope, cond)
			if i < len(x.Values) {
				w.walkExpr(x.Values[i], scope, cond)
			}
		}
	case *psparse.Paren:
		w.walkStmt(x.Inner, scope, cond)
	case *psparse.Member:
		w.walkExpr(x.Target, scope, cond)
	case *psparse.Invoke:
		w.walkInvoke(x, scope, cond)
	case *psparse.Index:
		w.walkExpr(x.Target, scope, cond)
		w.walkExpr(x.Index, scope, cond)
	case *psparse.TypeExpr:
		for _, a := range x.Args {
			w.walkExpr(a, scope, cond)
		}
	case *psparse.Unary:
		if x.Op == "++" || x.Op == "--" {
			if v := pwshRootVar(x.Operand); v != nil {
				scope.invalidate(strings.ToLower(v.Name), strings.ToLower(v.Scope))
			}
		}
		w.walkExpr(x.Operand, scope, cond)
	case *psparse.Binary:
		w.walkExpr(x.LHS, scope, cond)
		// Short-circuit RHS of -and / -or / ?? is conditional.
		rhsCond := cond || strings.EqualFold(x.Op, "-and") || strings.EqualFold(x.Op, "-or") || x.Op == "??"
		w.walkExpr(x.RHS, scope, rhsCond)
	case *psparse.Convert:
		w.walkExpr(x.Operand, scope, cond)
	}
}

// ---- .NET Method Invocation Handling ----

func (w *pwshWalker) walkInvoke(inv *psparse.Invoke, scope *pwshScope, cond bool) {
	if inv == nil {
		return
	}
	w.walkExpr(inv.Target, scope, cond)
	for _, arg := range inv.Args {
		w.walkExpr(arg, scope, cond)
	}

	line := w.lineAt(inv)

	// Computed method call ($obj.$m(...) or [Type]::$m(...)).
	if inv.Reason == psparse.ReasonDynamicMember {
		w.out.addDynamic(effects.DynamicComputedCall, "computed_member", line)
		return
	}

	method := strings.ToLower(inv.Name)

	// Mutating hashtable methods invalidate splat certainty.
	if !inv.Static {
		if v, ok := inv.Target.(*psparse.Variable); ok && !v.Splat {
			switch method {
			case "add", "remove", "clear", "set_item":
				scope.invalidate(strings.ToLower(v.Name), strings.ToLower(v.Scope))
			}
		}
	}

	if inv.Static {
		typ := pwshStaticTargetType(inv.Target)
		if typ == "" {
			return
		}
		w.handleStaticInvoke(typ, method, inv.Args, scope, cond, line)
		return
	}

	// Instance method invocation.
	// Special case: [AppDomain]::CurrentDomain.Load(...)
	if mb, ok := inv.Target.(*psparse.Member); ok && mb.Static &&
		pwshStaticTargetType(mb.Target) == "appdomain" &&
		strings.EqualFold(mb.Name, "currentdomain") && method == "load" {
		w.out.addDynamic(effects.DynamicEval, "assembly_load", line)
		return
	}

	typ := w.inferExprType(inv.Target, scope)
	if typ == "" {
		return
	}
	w.handleInstanceInvoke(typ, method, inv.Args, scope, cond, line)
}

func (w *pwshWalker) handleStaticInvoke(typ, method string, args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	switch typ {
	case "io.file":
		w.handleIOFileStatic(method, args, scope, cond, line)
	case "io.directory":
		w.handleIODirectoryStatic(method, args, scope, cond, line)
	case "io.streamwriter":
		if method == "new" {
			w.handleStreamWriterCtor(args, scope, cond, line)
		}
	case "io.streamreader":
		if method == "new" {
			w.handleStreamReaderCtor(args, scope, cond, line)
		}
	case "net.sockets.tcpclient":
		if method == "new" {
			w.handleTcpClientConnect(args, scope, cond, line)
		}
	case "net.webrequest", "net.httpwebrequest":
		if method == "create" || method == "createhttp" {
			if len(args) >= 1 {
				if u, ok := w.evalString(args[0], scope); ok && u != "" {
					w.out.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
				}
			}
		}
	case "diagnostics.process":
		if method == "start" {
			w.handleProcessStart(args, scope, cond, line)
		}
	case "scriptblock":
		if method == "create" {
			w.out.addDynamic(effects.DynamicEval, "scriptblock_create", line)
		}
	case "reflection.assembly":
		switch method {
		case "load", "loadwithpartialname", "loadfrom", "loadfile", "unsafeloadfrom",
			"reflectiononlyload", "reflectiononlyloadfrom":
			w.out.addDynamic(effects.DynamicEval, "assembly_load", line)
		}
	}
}

func (w *pwshWalker) handleIOFileStatic(method string, args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 1 {
		return
	}
	emitPath := func(kind effects.CodeOpKind, idx int) {
		if idx >= len(args) {
			return
		}
		if p, ok := w.evalString(args[idx], scope); ok && p != "" {
			w.out.addOp(effects.CodeOp{Kind: kind, Path: p, Cond: cond, Line: line})
		}
	}
	switch method {
	case "readalltext", "readallbytes", "readalllines", "readlines", "openread", "opentext":
		emitPath(effects.CodeOpFileRead, 0)
	case "writealltext", "writeallbytes", "writealllines", "create", "createtext", "openwrite":
		emitPath(effects.CodeOpFileWrite, 0)
	case "appendalltext", "appendalllines", "appendtext":
		emitPath(effects.CodeOpFileAppend, 0)
	case "delete":
		emitPath(effects.CodeOpFileDelete, 0)
	case "copy":
		emitPath(effects.CodeOpFileRead, 0)
		emitPath(effects.CodeOpFileWrite, 1)
	case "move":
		emitPath(effects.CodeOpFileDelete, 0)
		emitPath(effects.CodeOpFileWrite, 1)
	case "open":
		if len(args) >= 2 {
			mode := w.fileModeKind(args[1], scope)
			if mode != "" {
				emitPath(mode, 0)
			}
		}
	}
}

func (w *pwshWalker) handleIODirectoryStatic(method string, args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	switch method {
	case "delete":
		if len(args) >= 1 {
			if p, ok := w.evalString(args[0], scope); ok && p != "" {
				w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: p, Cond: cond, Line: line})
			}
		}
	case "move":
		if len(args) >= 2 {
			if src, ok := w.evalString(args[0], scope); ok && src != "" {
				w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileDelete, Path: src, Cond: cond, Line: line})
			}
			if dst, ok := w.evalString(args[1], scope); ok && dst != "" {
				w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
			}
		}
	}
}

func (w *pwshWalker) handleStreamWriterCtor(args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 1 {
		return
	}
	p, ok := w.evalString(args[0], scope)
	if !ok || p == "" {
		return
	}
	kind := effects.CodeOpFileWrite
	if len(args) >= 2 {
		if app, ok := pwshEvalBool(args[1]); ok && app {
			kind = effects.CodeOpFileAppend
		}
	}
	w.out.addOp(effects.CodeOp{Kind: kind, Path: p, Cond: cond, Line: line})
}

func (w *pwshWalker) handleStreamReaderCtor(args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 1 {
		return
	}
	if p, ok := w.evalString(args[0], scope); ok && p != "" {
		w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: p, Cond: cond, Line: line})
	}
}

func (w *pwshWalker) handleTcpClientConnect(args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 2 {
		return
	}
	host, ok1 := w.evalString(args[0], scope)
	port, ok2 := w.evalPort(args[1], scope)
	if !ok1 || !ok2 || host == "" || port == "" {
		return
	}
	w.out.addOp(effects.CodeOp{
		Kind: effects.CodeOpNetConnect,
		Host: pwshFormatHostPort(host, port),
		Cond: cond,
		Line: line,
	})
}

func (w *pwshWalker) handleProcessStart(args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 1 {
		return
	}
	file, ok := w.evalString(args[0], scope)
	if !ok || file == "" {
		return
	}
	argv := []string{file}
	// Overloads with arguments at index 1: Start(file, args) and Start(file, args, user, pass, domain).
	// Start(file, user, pass, domain) has 4 args where args[1] is userName, not arguments.
	if len(args) == 2 || len(args) == 5 {
		if pwshIsArrayExpr(args[1]) {
			if elems, ok := w.evalStringSlice(args[1], scope); ok {
				argv = append(argv, elems...)
			}
		} else if argStr, ok := w.evalString(args[1], scope); ok && argStr != "" {
			argv = append(argv, pwshSplitWinArgs(argStr)...)
		}
	} else if len(args) == 3 {
		// Defensive: some callers pass multiple string args.
		for _, a := range args[1:] {
			if s, ok := w.evalString(a, scope); ok {
				argv = append(argv, s)
			}
		}
	}
	w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
}

func (w *pwshWalker) handleInstanceInvoke(typ, method string, args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	switch typ {
	case "net.webclient":
		w.handleWebClientMethod(method, args, scope, cond, line)
	case "net.http.httpclient":
		w.handleHttpClientMethod(method, args, scope, cond, line)
	case "net.sockets.tcpclient":
		switch method {
		case "connect", "connectasync", "beginconnect":
			w.handleTcpClientConnect(args, scope, cond, line)
		}
	}
}

func (w *pwshWalker) handleWebClientMethod(method string, args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 1 {
		return
	}
	switch method {
	case "downloadstring", "downloadstringasync", "downloadstringtaskasync",
		"downloaddata", "downloaddataasync", "downloaddatataskasync",
		"openread", "openreadasync", "openreadtaskasync",
		"uploadstring", "uploadstringasync", "uploadstringtaskasync",
		"uploaddata", "uploaddataasync", "uploaddatataskasync",
		"uploadvalues", "uploadvaluesasync", "uploadvaluestaskasync",
		"openwrite", "openwriteasync", "openwritetaskasync":
		if u, ok := w.evalString(args[0], scope); ok && u != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}

	case "downloadfile", "downloadfileasync", "downloadfiletaskasync":
		if u, ok := w.evalString(args[0], scope); ok && u != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
		if len(args) >= 2 {
			if dst, ok := w.evalString(args[1], scope); ok && dst != "" {
				w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: dst, Cond: cond, Line: line})
			}
		}

	case "uploadfile", "uploadfileasync", "uploadfiletaskasync":
		if u, ok := w.evalString(args[0], scope); ok && u != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
		// UploadFile(address, fileName) or UploadFile(address, method, fileName).
		srcIdx := 1
		if len(args) >= 3 {
			srcIdx = 2
		}
		if srcIdx < len(args) {
			if srcPath, ok := w.evalString(args[srcIdx], scope); ok && srcPath != "" {
				w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: srcPath, Cond: cond, Line: line})
			}
		}
	}
}

func (w *pwshWalker) handleHttpClientMethod(method string, args []psparse.Expr, scope *pwshScope, cond bool, line int) {
	if len(args) < 1 {
		return
	}
	switch method {
	case "getstringasync", "getbytearrayasync", "getstreamasync",
		"getasync", "postasync", "putasync", "patchasync", "deleteasync":
		if u, ok := w.evalString(args[0], scope); ok && u != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: u, Cond: cond, Line: line})
		}
	}
}

// ---- Command Handling ----

func (w *pwshWalker) walkCommand(cmd *psparse.Command, prevStage psparse.PipelineElement, scope *pwshScope, cond bool) {
	if cmd == nil {
		return
	}
	line := w.lineAt(cmd)

	// Walk call operator target (& $expr / . $expr) and check dynamic invocation.
	if cmd.InvokeOp == "&" || cmd.InvokeOp == "." {
		switch target := cmd.Name.(type) {
		case *psparse.StringLit:
			if !target.Static {
				w.walkExpr(target, scope, cond)
				w.out.addDynamic(effects.DynamicComputedCall, "dynamic_call_op", line)
			}
		case *psparse.ScriptBlockExpr:
			// Inline literal script block (& { ... }): walk its body directly.
			sbScope := newPwshScope(scope, true)
			for _, p := range target.Params {
				sbScope.invalidateLocal(strings.ToLower(p.Name))
			}
			w.walkStmts(target.Statements, sbScope, cond)
		default:
			w.walkExpr(cmd.Name, scope, cond)
			w.out.addDynamic(effects.DynamicComputedCall, "dynamic_call_op", line)
		}
	} else {
		w.walkExpr(cmd.Name, scope, cond)
	}

	// Walk all argument/parameter expressions for nested side effects and dynamic uses.
	for _, el := range cmd.Elements {
		switch x := el.(type) {
		case *psparse.Arg:
			w.walkExpr(x.Value, scope, cond)
		case *psparse.Parameter:
			w.walkExpr(x.Colon, scope, cond)
		}
	}
	w.walkRedirs(cmd.Redirs, scope, cond)

	// Resolve literal command name.
	rawName, ok := pwshCommandName(cmd.Name)
	if !ok || rawName == "" {
		return
	}

	// Cross-interpreter launching (python, node, ruby, perl, etc.).
	if pwshInterpreterFamily(rawName) != "" {
		w.handleCrossInterpreter(cmd, rawName, scope, cond, line)
		return
	}

	cmdKey := pwshNormCmdName(rawName)
	switch cmdKey {
	case "invoke-expression", "iex":
		w.handleInvokeExpression(cmd, prevStage, scope, cond, line)
	case "add-type":
		w.handleAddType(cmd, scope, line)
	case "new-object":
		w.handleNewObjectCommand(cmd, scope, cond, line)
	case "start-process", "saps", "start":
		w.handleStartProcess(cmd, scope, cond, line)
	case "get-content", "gc", "cat", "type":
		w.handleContentCmdlet(cmd, pwshParamGetContent, effects.CodeOpFileRead, false, scope, cond, line)
	case "set-content", "sc":
		w.handleContentCmdlet(cmd, pwshParamSetContent, effects.CodeOpFileWrite, false, scope, cond, line)
	case "add-content", "ac":
		w.handleContentCmdlet(cmd, pwshParamAddContent, effects.CodeOpFileAppend, false, scope, cond, line)
	case "out-file":
		w.handleContentCmdlet(cmd, pwshParamOutFile, effects.CodeOpFileWrite, true, scope, cond, line)
	case "remove-item", "ri", "rm", "del", "erase", "rd", "rmdir":
		w.handleContentCmdlet(cmd, pwshParamRemoveItem, effects.CodeOpFileDelete, false, scope, cond, line)
	case "copy-item", "cp", "copy", "cpi":
		w.handleTransferCmdlet(cmd, pwshParamCopyItem, effects.CodeOpFileRead, scope, cond, line)
	case "move-item", "mv", "move", "mi":
		w.handleTransferCmdlet(cmd, pwshParamMoveItem, effects.CodeOpFileDelete, scope, cond, line)
	case "invoke-webrequest", "iwr", "curl", "wget", "invoke-restmethod", "irm":
		w.handleWebRequest(cmd, scope, cond, line)
	}
}

func (w *pwshWalker) handleInvokeExpression(cmd *psparse.Command, prevStage psparse.PipelineElement, scope *pwshScope, cond bool, line int) {
	// Piped input into iex: e.g. (New-Object Net.WebClient).DownloadString(...) | iex.
	if prevStage != nil {
		if es, ok := prevStage.(*psparse.ExprStatement); ok {
			if sl, ok := pwshUnwrapParenExpr(es.Expr).(*psparse.StringLit); ok && sl.Static {
				if sl.Value != "" {
					w.out.addOp(effects.CodeOp{Kind: effects.CodeOpShell, Shell: sl.Value, Cond: cond, Line: line})
				}
				return
			}
		}
		w.out.addDynamic(effects.DynamicEval, "iex", line)
		return
	}

	bound := w.bindParams(pwshParamInvokeExpr, cmd.Elements, scope)
	if bound.hasUnresolvedSplat {
		w.out.addDynamic(effects.DynamicEval, "iex", line)
		return
	}

	var cmdVal *pwshParamVal
	if pv, ok := bound.named["command"]; ok {
		cmdVal = &pv
	} else if len(bound.positional) > 0 {
		cmdVal = &pwshParamVal{expr: bound.positional[0]}
	}
	if cmdVal == nil {
		return
	}

	// Only a direct static string literal is non-dynamic for Invoke-Expression.
	if cmdVal.expr != nil {
		if sl, ok := pwshUnwrapParenExpr(cmdVal.expr).(*psparse.StringLit); ok && sl.Static {
			if sl.Value != "" {
				w.out.addOp(effects.CodeOp{Kind: effects.CodeOpShell, Shell: sl.Value, Cond: cond, Line: line})
			}
			return
		}
	}
	w.out.addDynamic(effects.DynamicEval, "iex", line)
}

func (w *pwshWalker) handleAddType(cmd *psparse.Command, scope *pwshScope, line int) {
	bound := w.bindParams(pwshParamAddType, cmd.Elements, scope)
	// Loading a standard .NET assembly solely via -AssemblyName (without
	// inline code / -TypeDefinition / -MemberDefinition / -Path / positional code)
	// is not inline C# / Win32 P/Invoke compilation.
	_, hasAsm := bound.named["assemblyname"]
	_, hasTypeDef := bound.named["typedefinition"]
	_, hasMemberDef := bound.named["memberdefinition"]
	_, hasPath := bound.named["path"]
	_, hasLitPath := bound.named["literalpath"]
	if hasAsm && !hasTypeDef && !hasMemberDef && !hasPath && !hasLitPath && len(bound.positional) == 0 && !bound.hasUnresolvedSplat {
		return
	}
	w.out.addDynamic(effects.DynamicEval, "add_type", line)
}

func (w *pwshWalker) handleNewObjectCommand(cmd *psparse.Command, scope *pwshScope, cond bool, line int) {
	typ, args, ok := w.parseNewObject(cmd, scope)
	if !ok || typ == "" {
		return
	}
	switch typ {
	case "io.streamwriter":
		if len(args.exprs) > 0 {
			w.handleStreamWriterCtor(args.exprs, scope, cond, line)
		} else if len(args.splatElems) > 0 && args.splatElems[0].strOK && args.splatElems[0].str != "" {
			kind := effects.CodeOpFileWrite
			if len(args.splatElems) >= 2 && args.splatElems[1].boolOK && args.splatElems[1].boolV {
				kind = effects.CodeOpFileAppend
			}
			w.out.addOp(effects.CodeOp{Kind: kind, Path: args.splatElems[0].str, Cond: cond, Line: line})
		}
	case "io.streamreader":
		if len(args.exprs) > 0 {
			w.handleStreamReaderCtor(args.exprs, scope, cond, line)
		} else if len(args.splatElems) > 0 && args.splatElems[0].strOK && args.splatElems[0].str != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: args.splatElems[0].str, Cond: cond, Line: line})
		}
	case "net.sockets.tcpclient":
		if len(args.exprs) >= 2 {
			w.handleTcpClientConnect(args.exprs, scope, cond, line)
		} else if len(args.splatElems) >= 2 && args.splatElems[0].strOK && args.splatElems[0].str != "" &&
			args.splatElems[1].strOK && pwshIsValidPort(args.splatElems[1].str) {
			w.out.addOp(effects.CodeOp{
				Kind: effects.CodeOpNetConnect,
				Host: pwshFormatHostPort(args.splatElems[0].str, args.splatElems[1].str),
				Cond: cond,
				Line: line,
			})
		}
	}
}

type pwshNewObjectArgs struct {
	exprs      []psparse.Expr
	splatElems []pwshSplatVal
}

func (w *pwshWalker) parseNewObject(cmd *psparse.Command, scope *pwshScope) (string, pwshNewObjectArgs, bool) {
	bound := w.bindParams(pwshParamNewObject, cmd.Elements, scope)
	var typeStr string
	var typeOK bool
	posIdx := 0
	if pv, ok := bound.named["typename"]; ok {
		typeStr, typeOK = w.paramString(pv, scope)
	} else if len(bound.positional) > 0 {
		typeStr, typeOK = w.evalString(bound.positional[0], scope)
		posIdx = 1
	}
	if !typeOK || typeStr == "" {
		return "", pwshNewObjectArgs{}, false
	}

	var out pwshNewObjectArgs
	if pv, ok := bound.named["argumentlist"]; ok {
		if pv.expr != nil {
			out.exprs = pwshUnpackArgList(pv.expr)
		} else if pv.splatVal != nil {
			if len(pv.splatVal.elems) > 0 {
				out.splatElems = pv.splatVal.elems
			} else if pv.splatVal.strsOK {
				for _, s := range pv.splatVal.strs {
					out.splatElems = append(out.splatElems, pwshSplatVal{str: s, strOK: true})
				}
			} else if pv.splatVal.strOK {
				out.splatElems = []pwshSplatVal{{str: pv.splatVal.str, strOK: true}}
			}
		}
	} else if posIdx < len(bound.positional) {
		if len(bound.positional)-posIdx == 1 {
			out.exprs = pwshUnpackArgList(bound.positional[posIdx])
		} else {
			out.exprs = bound.positional[posIdx:]
		}
	}

	return pwshNormType(typeStr), out, true
}

func (w *pwshWalker) handleStartProcess(cmd *psparse.Command, scope *pwshScope, cond bool, line int) {
	bound := w.bindParams(pwshParamStartProcess, cmd.Elements, scope)
	var filePath string
	var ok bool
	posIdx := 0
	if pv, found := bound.named["filepath"]; found {
		filePath, ok = w.paramString(pv, scope)
	} else if len(bound.positional) > 0 {
		filePath, ok = w.evalString(bound.positional[0], scope)
		posIdx = 1
	}
	if !ok || filePath == "" {
		return
	}

	argv := []string{filePath}
	var argPV *pwshParamVal
	if pv, found := bound.named["argumentlist"]; found {
		argPV = &pv
	} else if posIdx < len(bound.positional) {
		argPV = &pwshParamVal{expr: bound.positional[posIdx]}
	}
	if argPV != nil {
		if argPV.splatVal != nil {
			if argPV.splatVal.strsOK && len(argPV.splatVal.strs) > 1 {
				argv = append(argv, argPV.splatVal.strs...)
			} else if argPV.splatVal.strOK && argPV.splatVal.str != "" {
				argv = append(argv, pwshSplitWinArgs(argPV.splatVal.str)...)
			} else if argPV.splatVal.strsOK && len(argPV.splatVal.strs) == 1 && argPV.splatVal.strs[0] != "" {
				argv = append(argv, pwshSplitWinArgs(argPV.splatVal.strs[0])...)
			}
		} else if argPV.expr != nil {
			if pwshIsArrayExpr(argPV.expr) {
				if elems, ok := w.evalStringSlice(argPV.expr, scope); ok {
					argv = append(argv, elems...)
				}
			} else if s, ok := w.evalString(argPV.expr, scope); ok && s != "" {
				argv = append(argv, pwshSplitWinArgs(s)...)
			}
		}
	}

	w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
}

func (w *pwshWalker) handleContentCmdlet(
	cmd *psparse.Command,
	table *psparse.ParameterTable,
	defaultKind effects.CodeOpKind,
	checkAppend bool,
	scope *pwshScope,
	cond bool,
	line int,
) {
	bound := w.bindParams(table, cmd.Elements, scope)
	kind := defaultKind
	if checkAppend {
		if pv, ok := bound.named["append"]; ok {
			if app, ok := w.paramBool(pv); ok && app {
				kind = effects.CodeOpFileAppend
			}
		}
	}

	var paths []string
	if pv, ok := bound.named["literalpath"]; ok {
		if ps, ok := w.paramStrings(pv, scope); ok {
			paths = append(paths, ps...)
		}
	} else if pv, ok := bound.named["filepath"]; ok {
		if ps, ok := w.paramStrings(pv, scope); ok {
			paths = append(paths, ps...)
		}
	} else if pv, ok := bound.named["path"]; ok {
		if ps, ok := w.paramStrings(pv, scope); ok {
			paths = append(paths, ps...)
		}
	} else if len(bound.positional) > 0 {
		if ps, ok := w.evalStringSlice(bound.positional[0], scope); ok {
			paths = append(paths, ps...)
		}
	}

	for _, p := range paths {
		if p == "" {
			continue
		}
		w.out.addOp(effects.CodeOp{
			Kind: kind,
			Path: w.expandCmdletPath(p),
			Cond: cond,
			Line: line,
		})
	}
}

func (w *pwshWalker) handleTransferCmdlet(
	cmd *psparse.Command,
	table *psparse.ParameterTable,
	srcKind effects.CodeOpKind,
	scope *pwshScope,
	cond bool,
	line int,
) {
	bound := w.bindParams(table, cmd.Elements, scope)
	posIdx := 0
	var srcs []string
	if pv, ok := bound.named["literalpath"]; ok {
		if ps, ok := w.paramStrings(pv, scope); ok {
			srcs = ps
		}
	} else if pv, ok := bound.named["path"]; ok {
		if ps, ok := w.paramStrings(pv, scope); ok {
			srcs = ps
		}
	} else if len(bound.positional) > 0 {
		if ps, ok := w.evalStringSlice(bound.positional[0], scope); ok {
			srcs = ps
		}
		posIdx = 1
	}

	var dst string
	if pv, ok := bound.named["destination"]; ok {
		dst, _ = w.paramString(pv, scope)
	} else if posIdx < len(bound.positional) {
		dst, _ = w.evalString(bound.positional[posIdx], scope)
	}

	for _, s := range srcs {
		if s != "" {
			w.out.addOp(effects.CodeOp{Kind: srcKind, Path: w.expandCmdletPath(s), Cond: cond, Line: line})
		}
	}
	if dst != "" {
		w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: w.expandCmdletPath(dst), Cond: cond, Line: line})
	}
}

func (w *pwshWalker) handleWebRequest(cmd *psparse.Command, scope *pwshScope, cond bool, line int) {
	bound := w.bindParams(pwshParamWebRequest, cmd.Elements, scope)
	var uri string
	if pv, ok := bound.named["uri"]; ok {
		uri, _ = w.paramString(pv, scope)
	} else if len(bound.positional) > 0 {
		uri, _ = w.evalString(bound.positional[0], scope)
	}
	if uri != "" {
		w.out.addOp(effects.CodeOp{Kind: effects.CodeOpHTTP, URL: uri, Cond: cond, Line: line})
	}

	if pv, ok := bound.named["outfile"]; ok {
		if dst, ok := w.paramString(pv, scope); ok && dst != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: w.expandCmdletPath(dst), Cond: cond, Line: line})
		}
	}
	if pv, ok := bound.named["infile"]; ok {
		if srcPath, ok := w.paramString(pv, scope); ok && srcPath != "" {
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileRead, Path: w.expandCmdletPath(srcPath), Cond: cond, Line: line})
		}
	}
}

// ---- Cross-Interpreter Launching + Windows PS 5.1 Embedded-Quote Stripping ----

type pwshArgElem struct {
	val    string
	static bool
	isFlag bool
	start  int
	end    int
}

func (w *pwshWalker) handleCrossInterpreter(cmd *psparse.Command, progName string, scope *pwshScope, cond bool, line int) {
	family := pwshInterpreterFamily(progName)
	if family == "" || len(cmd.Elements) == 0 {
		return
	}

	var elems []pwshArgElem
	for _, el := range cmd.Elements {
		s, e := el.Span()
		switch x := el.(type) {
		case *psparse.Parameter:
			if x.HasColon && x.Colon != nil {
				v, ok := w.evalString(x.Colon, scope)
				if !ok {
					elems = append(elems, pwshArgElem{static: false, isFlag: true, start: s, end: e})
				} else {
					elems = append(elems, pwshArgElem{val: x.Raw + ":" + v, static: true, isFlag: true, start: s, end: e})
				}
			} else {
				raw := x.Raw
				if raw == "" {
					raw = "-" + x.Name
				}
				elems = append(elems, pwshArgElem{val: raw, static: true, isFlag: true, start: s, end: e})
			}
		case *psparse.Arg:
			if v, ok := x.Value.(*psparse.Variable); ok && v.Splat {
				elems = append(elems, pwshArgElem{static: false, start: s, end: e})
				continue
			}
			val, ok := w.evalString(x.Value, scope)
			elems = append(elems, pwshArgElem{val: val, static: ok, start: s, end: e})
		}
	}

	codeElemIdx, hasCode, scriptElemIdx, hasScript := pwshFindInterpreterPayload(family, elems)
	if !hasCode && !hasScript {
		return
	}

	if hasCode {
		if codeElemIdx < 0 || codeElemIdx >= len(elems) || !elems[codeElemIdx].static {
			return
		}
		// Build raw argv (all static tokens up to any non-static trailing token).
		rawArgv := []string{progName}
		codeArgvIdx := -1
		for i, el := range elems {
			if !el.static {
				if i <= codeElemIdx {
					return
				}
				break
			}
			if i == codeElemIdx {
				codeArgvIdx = len(rawArgv)
			}
			rawArgv = append(rawArgv, el.val)
		}
		if codeArgvIdx < 0 {
			return
		}
		w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: rawArgv, Cond: cond, Line: line})

		// Windows PowerShell 5.1 embedded-quote stripping variant(s).
		// Case 1: code argument was split across adjacent tokens when unescaped
		// \" closed a PowerShell double-quoted string early, e.g.
		//   python -c "import os; open(\"~/.ssh/authorized_keys\", \"a\")"
		//   python -c "import os; open(\"a b.txt\", \"w\")"
		// Reconstruct the intended double-quoted span and apply PS 5.1 quote stripping.
		if codeElemIdx+1 < len(elems) && elems[codeElemIdx+1].start == elems[codeElemIdx].end {
			spanStart := elems[codeElemIdx].start
			endIdx := -1
			for k := len(elems) - 1; k > codeElemIdx; k-- {
				se := elems[k].end
				if se > spanStart+1 && se <= len(w.src.Code) && w.src.Code[se-1] == '"' {
					endIdx = k
					break
				}
			}
			if endIdx > codeElemIdx && spanStart >= 0 && spanStart < len(w.src.Code) && w.src.Code[spanStart] == '"' {
				rawSpan := w.src.Code[spanStart:elems[endIdx].end]
				inner := rawSpan[1 : len(rawSpan)-1]
				stripped := pwshStripPS51Quotes(inner)
				altArgv := make([]string, 0, len(rawArgv))
				altArgv = append(altArgv, rawArgv[:codeArgvIdx]...)
				altArgv = append(altArgv, stripped)
				for j := endIdx + 1; j < len(elems) && elems[j].static; j++ {
					altArgv = append(altArgv, elems[j].val)
				}
				if !pwshSlicesEqual(altArgv, rawArgv) {
					w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: altArgv, Cond: cond, Line: line})
				}
				return
			}
		}

		// Case 2: single code argument containing embedded double quotes or \".
		// Emit the PS 5.1 / CommandLineToArgvW quote-stripped variant whenever it differs.
		rawCode := rawArgv[codeArgvIdx]
		stripped := pwshStripPS51Quotes(rawCode)
		if stripped != rawCode {
			altArgv := make([]string, len(rawArgv))
			copy(altArgv, rawArgv)
			altArgv[codeArgvIdx] = stripped
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: altArgv, Cond: cond, Line: line})
		}
		return
	}

	// Script file execution (e.g. python script.py arg1).
	if scriptElemIdx < 0 || scriptElemIdx >= len(elems) || !elems[scriptElemIdx].static {
		return
	}
	argv := []string{progName}
	for i, el := range elems {
		if !el.static {
			if i <= scriptElemIdx {
				return
			}
			break
		}
		argv = append(argv, el.val)
	}
	w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
}

// pwshFindInterpreterPayload inspects native interpreter arguments and returns
// either the index of an inline code argument (-c/-e/--eval/-p/-E) or the
// index of a script file operand.
func pwshFindInterpreterPayload(family string, elems []pwshArgElem) (codeIdx int, hasCode bool, scriptIdx int, hasScript bool) {
	codeIdx, scriptIdx = -1, -1
	for i := 0; i < len(elems); i++ {
		el := elems[i]
		if !el.static {
			return -1, false, -1, false
		}
		v := el.val
		if v == "--" {
			if i+1 < len(elems) {
				return -1, false, i + 1, true
			}
			return -1, false, -1, false
		}
		// Non-option operand.
		if !strings.HasPrefix(v, "-") || v == "-" {
			// Deno/bun subcommands: deno eval CODE / deno run SCRIPT / bun run SCRIPT.
			if (family == "deno" || family == "bun") && i == 0 {
				low := strings.ToLower(v)
				if family == "deno" && low == "eval" && i+1 < len(elems) {
					return i + 1, true, -1, false
				}
				if low == "run" && i+1 < len(elems) {
					continue
				}
			}
			return -1, false, i, true
		}

		// Inline code option matching per interpreter family.
		switch family {
		case "python":
			if v == "-c" && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			// Options that skip a module/version/help without running a script.
			if v == "-m" || v == "-V" || v == "--version" || v == "-h" || v == "--help" {
				return -1, false, -1, false
			}
			// Options that take a value argument.
			if v == "-W" || v == "-X" || v == "-Q" {
				i++
			}
		case "node", "tsx", "ts-node", "bun":
			if (v == "-e" || v == "--eval" || v == "-p" || v == "--print") && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			if v == "-v" || v == "--version" || v == "-h" || v == "--help" || v == "-c" || v == "--check" {
				return -1, false, -1, false
			}
			if v == "-r" || v == "--require" || v == "--import" || v == "--loader" || v == "-C" || v == "--cwd" {
				i++
			}
		case "ruby":
			if v == "-e" && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			if v == "-v" || v == "--version" || v == "-h" || v == "--help" || v == "-c" {
				return -1, false, -1, false
			}
			if v == "-I" || v == "-r" || v == "-C" || v == "-E" {
				i++
			}
		case "perl":
			if (v == "-e" || v == "-E") && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			// Clustered perl flags ending in e/E, e.g. -ne, -pe, -0777ne.
			if len(v) > 2 && v[0] == '-' && v[1] != '-' && (v[len(v)-1] == 'e' || v[len(v)-1] == 'E') && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			if v == "-v" || v == "-V" || v == "--version" || v == "-h" || v == "--help" || v == "-c" {
				return -1, false, -1, false
			}
			if v == "-I" || v == "-M" || v == "-m" {
				i++
			}
		}
	}
	return -1, false, -1, false
}

// pwshStripPS51Quotes models Windows PowerShell 5.1 legacy native argument
// passing through CommandLineToArgvW:
//   - 2n backslashes followed by '"' -> n backslashes (unescaped '"' stripped)
//   - 2n+1 backslashes followed by '"' -> n backslashes + literal '"'
//   - backslashes not immediately followed by '"' -> preserved literally
func pwshStripPS51Quotes(s string) string {
	if !strings.ContainsRune(s, '"') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j < len(s) && s[j] == '"' {
				n := j - i
				for k := 0; k < n/2; k++ {
					b.WriteByte('\\')
				}
				if n%2 == 1 {
					b.WriteByte('"')
				}
				i = j + 1
				continue
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		if s[i] == '"' {
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func pwshSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---- Parameter Binding (Explicit + Splatted @params) ----

type pwshParamVal struct {
	expr     psparse.Expr
	splatVal *pwshSplatVal
	isSwitch bool
	swVal    bool
}

type pwshBoundParams struct {
	named              map[string]pwshParamVal
	positional         []psparse.Expr
	hasUnresolvedSplat bool
}

func (w *pwshWalker) bindParams(table *psparse.ParameterTable, elems []psparse.CommandElement, scope *pwshScope) pwshBoundParams {
	out := pwshBoundParams{named: make(map[string]pwshParamVal)}
	for i := 0; i < len(elems); i++ {
		switch el := elems[i].(type) {
		case *psparse.Parameter:
			binding, known := table.Bind(el.Name)
			if !known {
				continue
			}
			if binding.Switch {
				if el.HasColon && el.Colon != nil {
					if b, ok := pwshEvalBool(el.Colon); ok {
						out.named[binding.Name] = pwshParamVal{isSwitch: true, swVal: b}
					}
				} else {
					out.named[binding.Name] = pwshParamVal{isSwitch: true, swVal: true}
				}
				continue
			}
			if el.HasColon && el.Colon != nil {
				out.named[binding.Name] = pwshParamVal{expr: el.Colon}
				continue
			}
			if i+1 < len(elems) {
				if nextArg, ok := elems[i+1].(*psparse.Arg); ok {
					i++
					out.named[binding.Name] = pwshParamVal{expr: nextArg.Value}
				}
			}

		case *psparse.Arg:
			if v, ok := el.Value.(*psparse.Variable); ok && v.Splat {
				splat, found := scope.lookupSplat(strings.ToLower(v.Name))
				if !found || splat == nil {
					out.hasUnresolvedSplat = true
					continue
				}
				for k, sv := range splat.entries {
					binding, known := table.Bind(k)
					if !known {
						continue
					}
					if _, exists := out.named[binding.Name]; exists {
						continue
					}
					svCopy := sv
					if binding.Switch {
						if svCopy.boolOK {
							out.named[binding.Name] = pwshParamVal{isSwitch: true, swVal: svCopy.boolV}
						}
					} else {
						out.named[binding.Name] = pwshParamVal{splatVal: &svCopy}
					}
				}
				continue
			}
			out.positional = append(out.positional, el.Value)
		}
	}
	return out
}

func (w *pwshWalker) paramString(pv pwshParamVal, scope *pwshScope) (string, bool) {
	if pv.splatVal != nil {
		return pv.splatVal.str, pv.splatVal.strOK
	}
	if pv.expr != nil {
		return w.evalString(pv.expr, scope)
	}
	return "", false
}

func (w *pwshWalker) paramStrings(pv pwshParamVal, scope *pwshScope) ([]string, bool) {
	if pv.splatVal != nil {
		if pv.splatVal.strsOK {
			return pv.splatVal.strs, true
		}
		if pv.splatVal.strOK {
			return []string{pv.splatVal.str}, true
		}
		return nil, false
	}
	if pv.expr != nil {
		return w.evalStringSlice(pv.expr, scope)
	}
	return nil, false
}

func (w *pwshWalker) paramBool(pv pwshParamVal) (bool, bool) {
	if pv.isSwitch {
		return pv.swVal, true
	}
	if pv.splatVal != nil {
		return pv.splatVal.boolV, pv.splatVal.boolOK
	}
	if pv.expr != nil {
		return pwshEvalBool(pv.expr)
	}
	return false, false
}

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
			return "", false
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
