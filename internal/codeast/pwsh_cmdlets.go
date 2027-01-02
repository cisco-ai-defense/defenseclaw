// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"
	"time"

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
	redirData := ""
	if len(cmd.Redirs) > 0 {
		if rn, ok := pwshCommandName(cmd.Name); ok {
			switch pwshNormCmdName(rn) {
			case "write-output", "echo", "write":
				if len(cmd.Elements) == 1 {
					if arg, ok := cmd.Elements[0].(*psparse.Arg); ok {
						if d, ok := w.evalString(arg.Value, scope); ok {
							redirData = sanitizeWriteData(d)
						}
					}
				}
			}
		}
	}
	w.walkRedirs(cmd.Redirs, redirData, scope, cond)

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
		w.handleContentCmdlet(cmd, nil, pwshParamGetContent, effects.CodeOpFileRead, false, scope, cond, line)
	case "set-content", "sc":
		w.handleContentCmdlet(cmd, prevStage, pwshParamSetContent, effects.CodeOpFileWrite, false, scope, cond, line)
	case "add-content", "ac":
		w.handleContentCmdlet(cmd, prevStage, pwshParamAddContent, effects.CodeOpFileAppend, false, scope, cond, line)
	case "out-file":
		w.handleContentCmdlet(cmd, prevStage, pwshParamOutFile, effects.CodeOpFileWrite, true, scope, cond, line)
	case "remove-item", "ri", "rm", "del", "erase", "rd", "rmdir":
		w.handleContentCmdlet(cmd, nil, pwshParamRemoveItem, effects.CodeOpFileDelete, false, scope, cond, line)
	case "copy-item", "cp", "copy", "cpi":
		w.handleTransferCmdlet(cmd, pwshParamCopyItem, effects.CodeOpFileRead, scope, cond, line)
	case "move-item", "mv", "move", "mi":
		w.handleTransferCmdlet(cmd, pwshParamMoveItem, effects.CodeOpFileDelete, scope, cond, line)
	case "invoke-webrequest", "iwr", "curl", "wget", "invoke-restmethod", "irm":
		w.handleWebRequest(cmd, scope, cond, line)
	}
}

func (w *pwshWalker) handleInvokeExpression(cmd *psparse.Command, prevStage psparse.PipelineElement, scope *pwshScope, cond bool, line int) {
	// Piped input into iex: e.g. (New-Object Net.WebClient).DownloadString(...) | iex
	// or [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(...)) | iex.
	if prevStage != nil {
		w.out.addDynamic(effects.DynamicEval, "iex", line)
		if es, ok := prevStage.(*psparse.ExprStatement); ok {
			if s, ok := w.evalString(es.Expr, scope); ok && s != "" {
				w.mergeDecodedPass(s, cond)
			}
		}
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

	if cmdVal.expr != nil {
		if lit, ok := cmdVal.expr.(*psparse.StringLit); ok && lit.Static {
			if s := lit.Value; s != "" && w.decodeDepth == 0 {
				if left := time.Until(w.deadline).Microseconds(); left > 0 {
					sub := extractPowerShellDepth(effects.CodeSource{
						Program: "powershell",
						Code:    s,
						CWD:     w.src.CWD,
						Home:    w.src.Home,
						Foreign: w.src.Foreign,
					}, uint64(left), w.decodeDepth+1)
					if sub.Complete && len(sub.Ops) == 0 && len(sub.Dynamic) == 0 {
						return
					}
					w.out.addDynamic(effects.DynamicEval, "iex", line)
					if sub.Complete {
						for _, op := range sub.Ops {
							op.Cond = op.Cond || cond
							w.out.addOp(op)
						}
						for _, d := range sub.Dynamic {
							w.out.addDynamic(d.Kind, d.Primitive, d.Line)
						}
					}
					return
				}
			}
		}
	}
	w.out.addDynamic(effects.DynamicEval, "iex", line)
	if s, ok := w.paramString(*cmdVal, scope); ok && s != "" {
		w.mergeDecodedPass(s, cond)
	}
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
	prevStage psparse.PipelineElement,
	table *psparse.ParameterTable,
	defaultKind effects.CodeOpKind,
	checkAppend bool,
	scope *pwshScope,
	cond bool,
	line int,
) {
	bound := w.bindParams(table, cmd.Elements, scope)
	if bound.unknownParam {
		return
	}
	kind := defaultKind
	if checkAppend {
		if pv, ok := bound.named["append"]; ok {
			if app, ok := w.paramBool(pv); ok && app {
				kind = effects.CodeOpFileAppend
			}
		}
	}

	var paths []string
	pathFromPos := false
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
		pathFromPos = true
		if ps, ok := w.evalStringSlice(bound.positional[0], scope); ok {
			paths = append(paths, ps...)
		}
	}

	var data string
	if kind == effects.CodeOpFileWrite || kind == effects.CodeOpFileAppend {
		if pv, ok := bound.named["value"]; ok {
			if s, ok := w.paramString(pv, scope); ok {
				data = s
			}
		} else if pv, ok := bound.named["inputobject"]; ok {
			if s, ok := w.paramString(pv, scope); ok {
				data = s
			}
		} else if table != pwshParamOutFile {
			valIdx := 0
			if pathFromPos {
				valIdx = 1
			}
			if valIdx < len(bound.positional) {
				if s, ok := w.evalString(bound.positional[valIdx], scope); ok {
					data = s
				}
			}
		}
		if data == "" && prevStage != nil {
			switch ps := prevStage.(type) {
			case *psparse.ExprStatement:
				if s, ok := w.evalString(ps.Expr, scope); ok {
					data = s
				}
			case *psparse.Command:
				if raw, ok := pwshCommandName(ps.Name); ok {
					switch pwshNormCmdName(raw) {
					case "write-output", "echo", "write":
						if len(ps.Elements) == 1 {
							if arg, ok := ps.Elements[0].(*psparse.Arg); ok {
								if s, ok := w.evalString(arg.Value, scope); ok {
									data = s
								}
							}
						}
					}
				}
			}
		}
		data = sanitizeWriteData(data)
	}

	for _, p := range paths {
		if p == "" {
			continue
		}
		w.out.addOp(effects.CodeOp{
			Kind: kind,
			Path: w.expandCmdletPath(p),
			Data: data,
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
	if bound.unknownParam {
		return
	}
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
	unknownParam       bool
}

func (w *pwshWalker) bindParams(table *psparse.ParameterTable, elems []psparse.CommandElement, scope *pwshScope) pwshBoundParams {
	out := pwshBoundParams{named: make(map[string]pwshParamVal)}
	endOfParams := false
	for i := 0; i < len(elems); i++ {
		switch el := elems[i].(type) {
		case *psparse.Parameter:
			// Standalone "--" ends parameter parsing in PowerShell; subsequent
			// tokens are positional arguments even if they start with "-".
			if el.Name == "-" && el.Raw == "--" {
				endOfParams = true
				continue
			}
			binding, known := table.Bind(el.Name)
			if !known {
				if sw, ok := pwshFallbackCommonParam(el.Name); ok {
					if !sw && !el.HasColon && i+1 < len(elems) {
						if _, nextIsArg := elems[i+1].(*psparse.Arg); nextIsArg {
							i++
						}
					}
					continue
				}
				out.unknownParam = true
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
						if _, ok := pwshFallbackCommonParam(k); !ok {
							out.unknownParam = true
						}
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
			if !endOfParams && w.isUnquotedFlagArg(el.Value) {
				out.unknownParam = true
				continue
			}
			out.positional = append(out.positional, el.Value)
		}
	}
	return out
}

// pwshFallbackCommonParam matches exact PowerShell common and ShouldProcess
// parameter names/aliases so they are never treated as unknown POSIX flags
// even when a command's parameter table omits -WhatIf/-Confirm.
func pwshFallbackCommonParam(name string) (isSwitch bool, ok bool) {
	switch strings.ToLower(name) {
	case "verbose", "vb", "debug", "db", "whatif", "wi", "confirm", "cf":
		return true, true
	case "erroraction", "ea", "warningaction", "wa", "informationaction", "infa",
		"progressaction", "proga", "errorvariable", "ev", "warningvariable", "wv",
		"informationvariable", "iv", "outvariable", "ov", "outbuffer", "ob",
		"pipelinevariable", "pv":
		return false, true
	}
	return false, false
}

// isUnquotedFlagArg reports whether an argument token was written unquoted with
// a leading flag dash followed by a letter (e.g., --target-directory="$HOME",
// -t"$HOME"), which PowerShell parses as a fused bareword rather than a
// CommandParameterAst.
func (w *pwshWalker) isUnquotedFlagArg(e psparse.Expr) bool {
	sl, ok := e.(*psparse.StringLit)
	if !ok {
		return false
	}
	s0, s1 := sl.Span()
	raw := sl.Raw
	if s0 >= 0 && s1 > s0 && s1 <= len(w.src.Code) {
		raw = w.src.Code[s0:s1]
	}
	rest, dashed := pwshTrimFlagDashes(raw)
	if !dashed || rest == "" {
		return false
	}
	c := rest[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func pwshTrimFlagDashes(raw string) (string, bool) {
	if rest, ok := strings.CutPrefix(raw, "--"); ok {
		return rest, true
	}
	if rest, ok := strings.CutPrefix(raw, "-"); ok {
		return rest, true
	}
	for _, d := range []string{"\u2013", "\u2014", "\u2015"} {
		if rest, ok := strings.CutPrefix(raw, d); ok {
			rest = strings.TrimPrefix(rest, d)
			return rest, true
		}
	}
	return "", false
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
