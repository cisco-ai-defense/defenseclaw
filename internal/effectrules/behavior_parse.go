// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// ---------------------------------------------------------------------------
// Structured AST command extraction (POSIX, PowerShell, CMD, Argv)
// ---------------------------------------------------------------------------

type parsedCmd struct {
	program             string
	rawProgram          string
	args                []string
	assigns             []string
	redirs              []string
	raw                 string
	dialect             effects.Dialect
	pipeID              int
	pipePos             int
	stdoutFileRedir     bool
	psWhatIfActive      bool
	fromDblQuotedShellC bool
}

type parsedPipeline struct {
	id   int
	cmds []parsedCmd
}

func extractParsedCommandsWithContext(res effects.Result, call effects.Call, opts effects.Options, ctx BehaviorContext) ([]parsedCmd, []parsedPipeline) {
	switch call.Surface {
	case effects.SurfaceArgv:
		if len(call.Argv) == 0 {
			return nil, nil
		}
		d := opts.Dialect
		if d == effects.DialectNone {
			d = res.Dialect
		}
		pc := unwrapCmd(parsedCmd{
			rawProgram: call.Argv[0],
			program:    normProgName(call.Argv[0]),
			args:       append([]string(nil), call.Argv[1:]...),
			raw:        strings.Join(call.Argv, " "),
			dialect:    d,
		})
		if pc.dialect == effects.DialectPowerShell && isPSShouldProcessCmdlet(pc.program) {
			pc.psWhatIfActive = psArgvHasWhatIfSwitch(pc.args)
		}
		cs, ps := expandSubCommands([]parsedCmd{pc}, 0)
		return cs, ps
	case effects.SurfaceShell:
		if strings.TrimSpace(call.Command) == "" {
			return nil, nil
		}
		dialect := res.Dialect
		if dialect == effects.DialectNone {
			dialect = opts.Dialect
		}
		if dialect == effects.DialectNone {
			if opts.Flavor == effects.FlavorWindows {
				dialect = effects.DialectPowerShell
			} else {
				dialect = effects.DialectPOSIX
			}
		}
		allowHostLauncher := !ctx.HostScriptTwinOff
		switch dialect {
		case effects.DialectPowerShell:
			cs, ps := parsePSCommandsWith(call.Command, allowHostLauncher)
			if strings.Contains(call.Command, "<<") && (strings.Contains(call.Command, "; Write-Output ") || strings.Contains(call.Command, "; echo ")) {
				if pcs, pps := parsePOSIXCommandsWith(call.Command, allowHostLauncher); len(pcs) > 0 {
					cs = append(cs, pcs...)
					ps = append(ps, pps...)
				}
			}
			return cs, ps
		case effects.DialectCMD:
			return parseCMDCommandsWith(call.Command, allowHostLauncher)
		default:
			cs, ps := parsePOSIXCommandsWith(call.Command, allowHostLauncher)
			lowTrim := strings.ToLower(strings.TrimSpace(call.Command))
			if strings.HasPrefix(lowTrim, "start-process ") || strings.HasPrefix(lowTrim, "saps ") {
				if pcs, pps := parsePSCommandsWith(call.Command, allowHostLauncher); len(pcs) > 0 {
					cs = append(cs, pcs...)
					ps = append(ps, pps...)
				}
			}
			return cs, ps
		}
	default:
		return nil, nil
	}
}

func normProgName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, `\`, "/")
	s = path.Base(s)
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".cmd")
	s = strings.TrimSuffix(s, ".bat")
	return s
}

func parsePOSIXCommands(command string) ([]parsedCmd, []parsedPipeline) {
	return parsePOSIXCommandsWith(command, true)
}

func parsePOSIXCommandsWith(command string, allowHostLauncher bool) ([]parsedCmd, []parsedPipeline) {
	file, ok := shellparse.Parse(command)
	if !ok || file == nil {
		trimmed := command
		for step := 0; step < 6; step++ {
			cut := -1
			for _, sep := range []string{" ; Write-Output ", " ; echo ", "; Write-Output ", "; echo "} {
				if idx := strings.LastIndex(trimmed, sep); idx > cut {
					cut = idx
				}
			}
			if cut <= 0 {
				break
			}
			trimmed = strings.TrimSpace(trimmed[:cut])
			if f2, ok2 := shellparse.Parse(trimmed); ok2 && f2 != nil {
				file, ok = f2, true
				break
			}
		}
		if !ok || file == nil {
			return nil, nil
		}
	}
	var cmds []parsedCmd
	var pipes []parsedPipeline
	nextPipe := 1
	funcBodies := map[string]*syntax.Stmt{}
	exportedFuncs := map[string]bool{}
	walkedFuncs := map[string]bool{}

	var walkNode func(n syntax.Node, pipeID, pipePos int)
	walkFunc := func(name string) {
		if name == "" || walkedFuncs[name] {
			return
		}
		body, ok := funcBodies[name]
		if !ok || body == nil {
			return
		}
		walkedFuncs[name] = true
		walkNode(body, 0, 0)
	}
	walkNode = func(n syntax.Node, pipeID, pipePos int) {
		if n == nil || len(cmds) > 256 {
			return
		}
		switch x := n.(type) {
		case *syntax.File:
			for _, st := range x.Stmts {
				walkNode(st, 0, 0)
			}
		case *syntax.Stmt:
			if x == nil {
				return
			}
			if bin, ok := x.Cmd.(*syntax.BinaryCmd); ok && (bin.Op == syntax.Pipe || bin.Op == syntax.PipeAll) {
				pid := nextPipe
				nextPipe++
				var stages []*syntax.Stmt
				var flattenPipe func(st *syntax.Stmt)
				flattenPipe = func(st *syntax.Stmt) {
					if st == nil {
						return
					}
					if b, ok := st.Cmd.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
						flattenPipe(b.X)
						flattenPipe(b.Y)
						return
					}
					stages = append(stages, st)
				}
				flattenPipe(x)
				pl := parsedPipeline{id: pid}
				for idx, st := range stages {
					before := len(cmds)
					walkNode(st, pid, idx)
					for k := before; k < len(cmds); k++ {
						if cmds[k].pipeID == pid && cmds[k].pipePos == idx {
							pl.cmds = append(pl.cmds, cmds[k])
						}
					}
				}
				pipes = append(pipes, pl)
				return
			}
			var redirs []string
			for _, r := range x.Redirs {
				rs := renderSyntaxNode(r)
				if rs == "" && r != nil && r.Word != nil {
					rs = r.Op.String() + " " + wordPlainText(r.Word)
				}
				if rs != "" {
					redirs = append(redirs, rs)
				}
			}
			if callExpr, ok := x.Cmd.(*syntax.CallExpr); ok {
				pc := parsedCmd{
					redirs:  redirs,
					raw:     renderSyntaxNode(x),
					dialect: effects.DialectPOSIX,
					pipeID:  pipeID,
					pipePos: pipePos,
				}
				for _, a := range callExpr.Assigns {
					pc.assigns = append(pc.assigns, renderSyntaxNode(a))
					syntax.Walk(a, func(sub syntax.Node) bool {
						if cs, ok := sub.(*syntax.CmdSubst); ok {
							for _, sst := range cs.Stmts {
								walkNode(sst, 0, 0)
							}
							return false
						}
						return true
					})
				}
				for i, w := range callExpr.Args {
					val := wordPlainText(w)
					if i == 0 {
						pc.rawProgram = val
						pc.program = normProgName(val)
					} else {
						pc.args = append(pc.args, val)
					}
					syntax.Walk(w, func(sub syntax.Node) bool {
						if cs, ok := sub.(*syntax.CmdSubst); ok {
							for _, sst := range cs.Stmts {
								walkNode(sst, 0, 0)
							}
							return false
						}
						if ps, ok := sub.(*syntax.ProcSubst); ok {
							for _, sst := range ps.Stmts {
								walkNode(sst, 0, 0)
							}
							return false
						}
						return true
					})
				}
				pc = unwrapCmd(pc)
				cmds = append(cmds, pc)
				walkFunc(pc.program)
				switch pc.program {
				case "export", "declare", "typeset":
					hasF, hasX, hasN, endOpts := false, pc.program == "export", false, false
					for _, a := range pc.args {
						if !endOpts && a == "--" {
							endOpts = true
							continue
						}
						if !endOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
							if strings.ContainsRune(a[1:], 'f') {
								hasF = true
							}
							if strings.ContainsRune(a[1:], 'x') {
								hasX = true
							}
							if strings.ContainsRune(a[1:], 'n') {
								hasN = true
							}
							continue
						}
						if hasF {
							if hasN {
								delete(exportedFuncs, a)
							} else if hasX {
								exportedFuncs[a] = true
							}
						}
					}
				case "trap":
					isPreview, endOpts := false, false
					var pos []string
					for _, a := range pc.args {
						if !endOpts && a == "--" {
							endOpts = true
							continue
						}
						if !endOpts && strings.HasPrefix(a, "-") {
							if a == "-p" || a == "-l" {
								isPreview = true
							}
							continue
						}
						pos = append(pos, a)
					}
					if !isPreview && len(pos) >= 2 && pos[0] != "-" && pos[0] != "" {
						if tf, ok := shellparse.Parse(pos[0]); ok && tf != nil {
							walkNode(tf, 0, 0)
						}
					}
				default:
					if len(exportedFuncs) > 0 && pc.program != "" && mayRunExportedShellFunc(pc.program, pc.rawProgram) {
						for name := range exportedFuncs {
							walkFunc(name)
						}
					}
				}
				return
			}
			if decl, ok := x.Cmd.(*syntax.DeclClause); ok {
				variant := strings.ToLower(decl.Variant.Value)
				if variant == "export" || variant == "declare" || variant == "typeset" {
					pc := parsedCmd{
						rawProgram: decl.Variant.Value,
						program:    variant,
						redirs:     redirs,
						raw:        renderSyntaxNode(x),
						dialect:    effects.DialectPOSIX,
						pipeID:     pipeID,
						pipePos:    pipePos,
					}
					for _, a := range decl.Args {
						pc.args = append(pc.args, renderSyntaxNode(a))
					}
					cmds = append(cmds, pc)
					return
				}
			}
			if x.Cmd == nil {
				return
			}
			if fd, ok := x.Cmd.(*syntax.FuncDecl); ok {
				if fd.Name != nil && fd.Name.Value != "" && fd.Body != nil {
					funcBodies[fd.Name.Value] = fd.Body
					delete(walkedFuncs, fd.Name.Value)
				}
				return
			}
			syntax.Walk(x.Cmd, func(sub syntax.Node) bool {
				if sub == x.Cmd {
					return true
				}
				if st, ok := sub.(*syntax.Stmt); ok {
					walkNode(st, 0, 0)
					return false
				}
				return true
			})
		}
	}

	walkNode(file, 0, 0)
	cmds, subPipes := expandSubCommandsWithPipes(cmds, pipes, 0, allowHostLauncher)
	pipes = append(pipes, subPipes...)
	return cmds, pipes
}

func renderSyntaxNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return b.String()
}

func unescapeShellLit(v string) string {
	if !strings.ContainsRune(v, '\\') {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

func wordPlainText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if lit := w.Lit(); lit != "" && !strings.ContainsRune(lit, '\\') {
		return lit
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(unescapeShellLit(x.Value))
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, dp := range x.Parts {
				switch dx := dp.(type) {
				case *syntax.Lit:
					b.WriteString(dx.Value)
				default:
					b.WriteString(renderSyntaxNode(dx))
				}
			}
		default:
			b.WriteString(renderSyntaxNode(x))
		}
	}
	return b.String()
}

func parsePSCommands(command string) ([]parsedCmd, []parsedPipeline) {
	return parsePSCommandsWith(command, true)
}

func parsePSCommandsWith(command string, allowHostLauncher bool) ([]parsedCmd, []parsedPipeline) {
	sc, _, err := psparse.ParseEffects(command, psparse.Options{Dialect: psparse.DialectUnknown})
	if err != nil || sc == nil {
		return nil, nil
	}
	for _, d := range sc.Diagnostics {
		if d.Reason == psparse.ReasonUnbalanced {
			return nil, nil
		}
	}
	var cmds []parsedCmd
	var pipes []parsedPipeline
	nextPipe := 1

	var walkStmts func(stmts []psparse.Statement)
	var walkStmt func(st psparse.Statement)
	var walkExpr func(e psparse.Expr)

	psExprText := func(e psparse.Expr) string {
		if e == nil {
			return ""
		}
		switch x := e.(type) {
		case *psparse.StringLit:
			if x.Static {
				return x.Value
			}
			var b strings.Builder
			for _, part := range x.Parts {
				if part.Lit != "" {
					b.WriteString(part.Lit)
				} else if part.Expr != nil {
					a, end := part.Expr.Span()
					if a >= 0 && end >= a && end <= len(command) {
						b.WriteString(command[a:end])
					}
				}
			}
			if b.Len() > 0 {
				return b.String()
			}
			return x.Raw
		case *psparse.Number:
			return x.Text
		case *psparse.Variable:
			if x.Scope != "" {
				return "$" + x.Scope + ":" + x.Name
			}
			return "$" + x.Name
		default:
			a, b := e.Span()
			if a >= 0 && b >= a && b <= len(command) {
				return strings.TrimSpace(command[a:b])
			}
			return ""
		}
	}

	buildPSCmd := func(c *psparse.Command, pipeID, pipePos int) parsedCmd {
		a, b := c.Span()
		raw := ""
		if a >= 0 && b >= a && b <= len(command) {
			raw = strings.TrimSpace(command[a:b])
		}
		name := psExprText(c.Name)
		pc := parsedCmd{
			rawProgram: name,
			program:    normProgName(name),
			raw:        raw,
			dialect:    effects.DialectPowerShell,
			pipeID:     pipeID,
			pipePos:    pipePos,
		}
		for _, r := range c.Redirs {
			if r == nil {
				continue
			}
			pc.redirs = append(pc.redirs, r.Op+r.Merge+" "+psExprText(r.Target))
			if r.Merge == "" && (r.Op == ">" || r.Op == ">>" || r.Op == "1>" || r.Op == "1>>" || r.Op == "*>" || r.Op == "*>>") {
				pc.stdoutFileRedir = true
			}
		}
		checkWhatIf := isPSShouldProcessCmdlet(pc.program) && len(c.Redirs) == 0
		skipNextWhatIf := false
		whatIfActive := false
		for _, el := range c.Elements {
			switch x := el.(type) {
			case *psparse.Parameter:
				valText := ""
				if x.Colon != nil {
					valText = psExprText(x.Colon)
					pc.args = append(pc.args, "-"+x.Name+":"+valText)
					walkExpr(x.Colon)
				} else {
					pc.args = append(pc.args, "-"+x.Name)
				}
				if checkWhatIf {
					if skipNextWhatIf {
						skipNextWhatIf = false
					} else {
						pname := strings.ToLower(x.Name)
						if pname == "whatif" || pname == "wi" {
							if x.Colon == nil {
								whatIfActive = true
							} else {
								lv := strings.ToLower(strings.TrimSpace(valText))
								whatIfActive = lv == "$true" || lv == "true" || lv == "1"
							}
						} else if x.Colon == nil && psParamTakesValue(pname) {
							skipNextWhatIf = true
						}
					}
				}
			case *psparse.Arg:
				pc.args = append(pc.args, psExprText(x.Value))
				walkExpr(x.Value)
				skipNextWhatIf = false
			case psparse.Expr:
				pc.args = append(pc.args, psExprText(x))
				walkExpr(x)
				skipNextWhatIf = false
			}
		}
		pc.psWhatIfActive = whatIfActive
		return unwrapCmd(pc)
	}

	walkExpr = func(e psparse.Expr) {
		if e == nil || len(cmds) > 256 {
			return
		}
		switch x := e.(type) {
		case *psparse.SubExpr:
			walkStmts(x.Statements)
		case *psparse.Paren:
			walkStmt(x.Inner)
		case *psparse.ArrayExpr:
			walkStmts(x.Statements)
		case *psparse.ScriptBlockExpr:
			walkStmts(x.Statements)
		case *psparse.Member:
			walkExpr(x.Target)
		case *psparse.Invoke:
			walkExpr(x.Target)
			for _, arg := range x.Args {
				walkExpr(arg)
			}
		case *psparse.Binary:
			walkExpr(x.LHS)
			walkExpr(x.RHS)
		case *psparse.Unary:
			walkExpr(x.Operand)
		case *psparse.StringLit:
			for _, part := range x.Parts {
				if part.Expr != nil {
					walkExpr(part.Expr)
				}
			}
		}
	}

	walkStmt = func(st psparse.Statement) {
		if st == nil || len(cmds) > 256 {
			return
		}
		switch x := st.(type) {
		case *psparse.Command:
			cmds = append(cmds, buildPSCmd(x, 0, 0))
		case *psparse.Pipeline:
			pid := 0
			if len(x.Elements) > 1 {
				pid = nextPipe
				nextPipe++
			}
			var pl parsedPipeline
			pl.id = pid
			for idx, el := range x.Elements {
				switch e := el.(type) {
				case *psparse.Command:
					pc := buildPSCmd(e, pid, idx)
					cmds = append(cmds, pc)
					if pid > 0 {
						pl.cmds = append(pl.cmds, pc)
					}
				case *psparse.ExprStatement:
					walkExpr(e.Expr)
				}
			}
			if pid > 0 && len(pl.cmds) > 0 {
				pipes = append(pipes, pl)
			}
			if x.ChainRHS != nil {
				walkStmt(x.ChainRHS)
			}
		case *psparse.Assignment:
			walkStmt(x.RHS)
		case *psparse.ExprStatement:
			if _, isBareSB := x.Expr.(*psparse.ScriptBlockExpr); !isBareSB {
				walkExpr(x.Expr)
			}
		case *psparse.Block:
			for _, cond := range x.Conditions {
				walkStmt(cond)
			}
			for _, body := range x.Bodies {
				if body != nil {
					walkStmts(body.Statements)
				}
			}
		}
	}

	walkStmts = func(stmts []psparse.Statement) {
		for _, st := range stmts {
			walkStmt(st)
		}
	}

	walkStmts(sc.Statements)
	cmds, subPipes := expandSubCommandsWith(cmds, 0, allowHostLauncher)
	pipes = append(pipes, subPipes...)
	return cmds, pipes
}

func parseCMDCommands(command string) ([]parsedCmd, []parsedPipeline) {
	return parseCMDCommandsWith(command, true)
}

func parseCMDCommandsWith(command string, allowHostLauncher bool) ([]parsedCmd, []parsedPipeline) {
	var segments []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(command); i++ {
		ch := command[i]
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if !inQuote && (ch == '&' || ch == '|' || ch == '\n' || ch == '\r') {
			if s := strings.TrimSpace(cur.String()); s != "" {
				segments = append(segments, s)
			}
			cur.Reset()
			if i+1 < len(command) && command[i+1] == ch {
				i++
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		segments = append(segments, s)
	}
	var cmds []parsedCmd
	for _, seg := range segments {
		toks := splitSimpleWords(seg)
		if len(toks) == 0 {
			continue
		}
		pc := unwrapCmd(parsedCmd{
			rawProgram: toks[0],
			program:    normProgName(toks[0]),
			args:       toks[1:],
			raw:        seg,
			dialect:    effects.DialectCMD,
		})
		cmds = append(cmds, pc)
	}
	return expandSubCommandsWith(cmds, 0, allowHostLauncher)
}

func splitSimpleWords(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func unwrapCmd(pc parsedCmd) parsedCmd {
	for depth := 0; depth < 64 && pc.program != ""; depth++ {
		args := pc.args
		switch pc.program {
		case "sudo", "doas", "pkexec":
			i := 0
			for i < len(args) {
				a := args[i]
				if a == "--" {
					i++
					break
				}
				if strings.HasPrefix(a, "-") {
					if a == "-u" || a == "-g" || a == "-C" || a == "-h" || a == "-p" || a == "-r" || a == "-t" || a == "-T" || a == "-U" {
						i += 2
						continue
					}
					i++
					continue
				}
				if strings.Contains(a, "=") && !strings.HasPrefix(a, "/") {
					pc.assigns = append(pc.assigns, a)
					i++
					continue
				}
				break
			}
			if i >= len(args) {
				return pc
			}
			pc.rawProgram = args[i]
			pc.program = normProgName(args[i])
			pc.args = args[i+1:]
		case "env":
			i := 0
			for i < len(args) {
				a := args[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-C" || a == "-S" || a == "--chdir" || a == "--unset" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				if strings.Contains(a, "=") && !strings.HasPrefix(a, "/") {
					pc.assigns = append(pc.assigns, a)
					i++
					continue
				}
				break
			}
			if i >= len(args) {
				return pc
			}
			pc.rawProgram = args[i]
			pc.program = normProgName(args[i])
			pc.args = args[i+1:]
		case "nohup", "command", "exec", "setsid", "eatmydata":
			i := 0
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				if args[i] == "--" {
					i++
					break
				}
				if pc.program == "exec" && args[i] == "-a" {
					i += 2
					continue
				}
				i++
			}
			if i >= len(args) {
				return pc
			}
			pc.rawProgram = args[i]
			pc.program = normProgName(args[i])
			pc.args = args[i+1:]
		case "nice", "time", "timeout", "stdbuf", "ionice", "chrt", "taskset", "flock", "watch":
			i := skipWrapperOpts(pc.program, args)
			if i >= len(args) {
				return pc
			}
			pc.rawProgram = args[i]
			pc.program = normProgName(args[i])
			pc.args = args[i+1:]
		case "busybox":
			if len(args) == 0 {
				return pc
			}
			pc.rawProgram = args[0]
			pc.program = normProgName(args[0])
			pc.args = args[1:]
		case "chroot":
			i := 0
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				if args[i] == "--" {
					i++
					break
				}
				i++
			}
			// Skip the NEWROOT directory operand.
			i++
			if i >= len(args) {
				return pc
			}
			pc.rawProgram = args[i]
			pc.program = normProgName(args[i])
			pc.args = args[i+1:]
		default:
			return pc
		}
	}
	return pc
}

func skipWrapperOpts(prog string, args []string) int {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return i + 1
		}
		if strings.HasPrefix(a, "-") {
			switch prog {
			case "nice":
				if a == "-n" || a == "--adjustment" {
					i += 2
					continue
				}
			case "time":
				if a == "-o" || a == "-f" || a == "--output" || a == "--format" {
					i += 2
					continue
				}
			case "timeout":
				if a == "-k" || a == "-s" || a == "--kill-after" || a == "--signal" {
					i += 2
					continue
				}
			case "stdbuf":
				if a == "-i" || a == "-o" || a == "-e" {
					i += 2
					continue
				}
			case "ionice":
				if a == "-c" || a == "-n" || a == "-p" {
					i += 2
					continue
				}
			case "chrt":
				if a == "-i" || a == "-f" || a == "-r" || a == "-b" || a == "-o" {
					i++
					continue
				}
			case "taskset":
				if a == "-c" || a == "--cpu-list" {
					i += 2
					continue
				}
			case "watch":
				if a == "-n" || a == "--interval" {
					i += 2
					continue
				}
			}
			i++
			continue
		}
		if prog == "timeout" || prog == "flock" || prog == "chrt" {
			if i+1 < len(args) {
				i++
			}
		} else if prog == "taskset" && !slices.Contains(args[:i], "-c") && !slices.Contains(args[:i], "--cpu-list") {
			if i+1 < len(args) {
				i++
			}
		}
		break
	}
	return i
}

func expandSubCommands(cmds []parsedCmd, depth int) ([]parsedCmd, []parsedPipeline) {
	return expandSubCommandsWith(cmds, depth, true)
}

func expandSubCommandsWith(cmds []parsedCmd, depth int, allowHostLauncher bool) ([]parsedCmd, []parsedPipeline) {
	return expandSubCommandsWithPipes(cmds, nil, depth, allowHostLauncher)
}

func cmdFeedsShellPipeline(pc parsedCmd, pipes []parsedPipeline) bool {
	for _, pl := range pipes {
		if len(pl.cmds) < 2 {
			continue
		}
		last := pl.cmds[len(pl.cmds)-1].program
		if !isPOSIXShell(last) {
			continue
		}
		for _, stage := range pl.cmds[:len(pl.cmds)-1] {
			if stage.program == pc.program && stage.raw == pc.raw {
				return true
			}
		}
	}
	return false
}

func expandSubCommandsWithPipes(cmds []parsedCmd, pipes []parsedPipeline, depth int, allowHostLauncher bool) ([]parsedCmd, []parsedPipeline) {
	if depth >= 3 || len(cmds) > 256 {
		return cmds, nil
	}
	out := make([]parsedCmd, 0, len(cmds))
	var outPipes []parsedPipeline
	for _, pc := range cmds {
		out = append(out, pc)
		switch pc.program {
		case "cmd":
			for i := 0; i+1 < len(pc.args); i++ {
				if strings.EqualFold(pc.args[i], "/c") || strings.EqualFold(pc.args[i], "/k") {
					sub := strings.Join(pc.args[i+1:], " ")
					subCmds, subPipes := parseCMDCommands(sub)
					expCmds, expPipes := expandSubCommands(subCmds, depth+1)
					out = append(out, expCmds...)
					outPipes = append(outPipes, subPipes...)
					outPipes = append(outPipes, expPipes...)
					break
				}
			}
		case "sh", "bash", "zsh", "dash", "ksh", "su":
			if pc.program != "su" && argsHaveNoExec(pc.args) && !cmdFeedsShellPipeline(pc, pipes) {
				continue
			}
			for i := 0; i+1 < len(pc.args); i++ {
				a := pc.args[i]
				if a == "-c" || a == "-lc" || a == "-ec" || a == "--command" {
					// zsh does not support bash's `history -c` flag.
					if pc.program == "zsh" && strings.HasPrefix(strings.TrimSpace(pc.args[i+1]), "history ") {
						break
					}
					body := pc.args[i+1]
					subCmds, subPipes := parsePOSIXCommands(body)
					if strings.Contains(pc.raw, `"`) {
						for idx := range subCmds {
							subCmds[idx].fromDblQuotedShellC = true
						}
					}
					expCmds, expPipes := expandSubCommands(subCmds, depth+1)
					out = append(out, expCmds...)
					outPipes = append(outPipes, subPipes...)
					outPipes = append(outPipes, expPipes...)
					break
				}
			}
		case "powershell", "pwsh":
			if !allowHostLauncher {
				continue
			}
			for i := 0; i+1 < len(pc.args); i++ {
				la := strings.ToLower(pc.args[i])
				if la == "-c" || la == "-command" {
					firstArg := strings.TrimSpace(pc.args[i+1])
					if firstArg == "--%" || strings.HasPrefix(firstArg, "--%") {
						break
					}
					sub := strings.Trim(strings.Join(pc.args[i+1:], " "), `"'`)
					subCmds, subPipes := parsePSCommands(sub)
					expCmds, expPipes := expandSubCommands(subCmds, depth+1)
					out = append(out, expCmds...)
					outPipes = append(outPipes, subPipes...)
					outPipes = append(outPipes, expPipes...)
					break
				}
			}
		case "start-process", "saps", "start":
			if len(pc.args) > 0 {
				targetProg := pc.args[0]
				for i := 1; i+1 < len(pc.args); i++ {
					if strings.EqualFold(pc.args[i], "-argumentlist") || strings.EqualFold(pc.args[i], "-args") {
						argStr := managed.PowerShellLiteralValue(strings.Trim(pc.args[i+1], `"'`))
						argStr = strings.ReplaceAll(argStr, `\"`, `"`)
						subCmds, subPipes := parsePSCommands(targetProg + " " + argStr)
						expCmds, expPipes := expandSubCommands(subCmds, depth+1)
						out = append(out, expCmds...)
						outPipes = append(outPipes, subPipes...)
						outPipes = append(outPipes, expPipes...)
						break
					}
				}
			}
		}
	}
	return out, outPipes
}

func mayRunExportedShellFunc(prog, rawProg string) bool {
	if strings.Contains(rawProg, "/") {
		return true
	}
	switch prog {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash", "xargs", "env", "find", "sudo", "su", "doas", "nohup", "setsid", "timeout", "nice", "ionice", "stdbuf", "exec", "eval", "command":
		return true
	}
	return false
}

func isPSShouldProcessCmdlet(prog string) bool {
	switch strings.ToLower(strings.TrimSpace(prog)) {
	case "set-content", "sc", "add-content", "ac", "out-file",
		"remove-item", "ri", "rm", "rmdir", "rd", "del", "erase",
		"copy-item", "cp", "cpi", "move-item", "mv", "mi",
		"clear-content", "clc", "new-item", "ni",
		"clear-disk", "format-volume", "set-acl":
		return true
	}
	return false
}

func psParamTakesValue(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "path", "literalpath", "value", "inputobject", "destination",
		"name", "itemtype", "encoding", "filter", "include", "exclude",
		"stream", "delimiter", "width", "credential", "aclobject",
		"number", "friendlyname", "uniqueid", "driveletter",
		"filesystem", "newfilesystemlabel", "allocationunitsize",
		"partitionstyle", "cimsession", "throttlelimit", "asjob",
		"errorvariable", "outvariable", "outbuffer", "pipelinevariable",
		"erroraction", "warningaction", "informationaction", "progressaction":
		return true
	}
	return false
}

func psArgvHasWhatIfSwitch(args []string) bool {
	active := false
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if !strings.HasPrefix(a, "-") || len(a) < 2 {
			continue
		}
		raw := strings.ToLower(a[1:])
		name, val, hasColon := strings.Cut(raw, ":")
		if name == "whatif" || name == "wi" {
			if !hasColon {
				active = true
			} else {
				lv := strings.TrimSpace(val)
				active = lv == "$true" || lv == "true" || lv == "1"
			}
			continue
		}
		if !hasColon && psParamTakesValue(name) {
			skipNext = true
		}
	}
	return active
}
