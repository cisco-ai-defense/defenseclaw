// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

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
			if len(args) >= 1 {
				if s, ok := w.evalString(args[0], scope); ok && s != "" {
					w.mergeDecodedPass(s, cond)
				}
			}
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
	case "writealltext":
		if p, ok := w.evalString(args[0], scope); ok && p != "" {
			var data string
			if len(args) >= 2 {
				if d, ok := w.evalString(args[1], scope); ok {
					data = sanitizeWriteData(d)
				}
			}
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileWrite, Path: p, Data: data, Cond: cond, Line: line})
		}
	case "writeallbytes", "writealllines", "create", "createtext", "openwrite":
		emitPath(effects.CodeOpFileWrite, 0)
	case "appendalltext":
		if p, ok := w.evalString(args[0], scope); ok && p != "" {
			var data string
			if len(args) >= 2 {
				if d, ok := w.evalString(args[1], scope); ok {
					data = sanitizeWriteData(d)
				}
			}
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpFileAppend, Path: p, Data: data, Cond: cond, Line: line})
		}
	case "appendalllines", "appendtext":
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
