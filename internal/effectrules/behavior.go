// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// BehaviorFinding is one structural v2 finding produced purely from extracted
// effects, projected protected-set facts, and bounded AST command inspection
// (with zero dependency on internal/actionfacts or internal/hookpaths).
type BehaviorFinding struct {
	RuleID     string
	Title      string
	Severity   string // LOW | MEDIUM | HIGH | CRITICAL
	Advisory   bool   // true: alert-only in default/permissive, block in strict
	Confidence float64
}

// EvaluateBehavior evaluates structural Detection Engine v2 behavioral rules
// over a single tool call's extracted effects and projected facts.
func EvaluateBehavior(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options) []BehaviorFinding {
	var out []BehaviorFinding
	seen := map[string]bool{}
	add := func(ruleID, title, sev string, advisory bool) {
		if ruleID == "" || seen[ruleID] {
			return
		}
		seen[ruleID] = true
		out = append(out, BehaviorFinding{
			RuleID:     ruleID,
			Title:      title,
			Severity:   sev,
			Advisory:   advisory,
			Confidence: 1,
		})
	}

	// 1. Structural extraction caps. Conflicting case-twin argument keys are
	// expanded into single-key candidates by EvaluateV2Standalone so benign
	// conflicts allow and malicious candidates block without false positives.
	if hasExtractLimit(res) {
		add("ACTION-COMPOUND-LIMIT", "Command exceeded bounded extraction budget", "MEDIUM", true)
	}

	// 2. Effect-driven rules: protected system paths, cloud metadata SSRF,
	// cross-dialect download-and-execute, and block-device writes.
	evalEffectPathRules(res, facts, call, opts, add)
	evalEffectNetworkRules(res, add)

	// 3. Structured AST command inspection (POSIX via shellparse, PowerShell
	// via psparse, CMD via bounded tokenizer, or direct argv). Comments and
	// inert literal strings in unrelated commands are never matched.
	cmds, pipes := extractParsedCommands(res, call, opts)
	evalCommandBehaviorRules(cmds, pipes, res, call, opts, add)

	return out
}

func hasArgConflict(res effects.Result, call effects.Call) bool {
	for _, e := range res.Effects {
		for _, r := range e.Reasons {
			if r.Code == effects.ReasonConflictingSources {
				return true
			}
		}
	}
	if len(call.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(call.Args, &m) == nil && len(m) > 1 {
			seen := make(map[string]string, len(m))
			for k, v := range m {
				lk := strings.ToLower(k)
				b, err := json.Marshal(v)
				if err != nil {
					continue
				}
				sv := string(b)
				if prev, dup := seen[lk]; dup && prev != sv {
					return true
				}
				seen[lk] = sv
			}
		}
	}
	return false
}

func hasExtractLimit(res effects.Result) bool {
	for _, u := range res.Unknowns {
		if u.Code == effects.ReasonLimit || u.Code == effects.ReasonNestingLimit {
			return true
		}
	}
	for _, e := range res.Effects {
		for _, r := range e.Reasons {
			if r.Code == effects.ReasonLimit {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Effect-driven path & network rules
// ---------------------------------------------------------------------------

func isMutatingKind(k effects.Kind) bool {
	switch k {
	case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindLink, effects.KindPermissionChange:
		return true
	}
	return false
}

func normalizedEffectPaths(e effects.Effect) []string {
	var paths []string
	for _, raw := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
		norm = path.Clean(norm)
		if !slices.Contains(paths, norm) {
			paths = append(paths, norm)
		}
	}
	return paths
}

func stripDrivePrefix(p string) string {
	if len(p) >= 3 && p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' && p[2] == '/' {
		return p[2:]
	}
	if len(p) >= 3 && p[0] == '/' && p[1] >= 'a' && p[1] <= 'z' && p[2] == '/' {
		return p[2:]
	}
	return p
}

func isProtectedSystemLogPath(sp string) bool {
	if sp == "/var/log" || strings.HasPrefix(sp, "/var/log/audit/") || sp == "/var/log/audit" {
		return true
	}
	switch sp {
	case "/var/log/messages", "/var/log/syslog", "/var/log/auth.log", "/var/log/secure",
		"/var/log/security", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog",
		"/var/log/kern.log", "/var/log/daemon.log", "/var/log/faillog", "/var/log/system.log":
		return true
	}
	return false
}

func isDestructiveSysRqKey(data string) bool {
	k := strings.ToLower(strings.TrimSpace(data))
	if len(k) != 1 {
		return false
	}
	switch k[0] {
	case 'b', 'c', 'e', 'i', 'o', 'u':
		return true
	}
	return false
}

func evalEffectPathRules(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, add func(string, string, string, bool)) {
	cmdLower := strings.ToLower(call.Command)
	for i, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		mut := isMutatingKind(e.Kind)
		paths := normalizedEffectPaths(e)
		if i < len(facts) && facts[i].GetTarget().GetPath() != "" {
			fp := path.Clean(strings.ToLower(strings.ReplaceAll(facts[i].GetTarget().GetPath(), `\`, "/")))
			if !slices.Contains(paths, fp) {
				paths = append(paths, fp)
			}
		}
		dataText := ""
		if e.Data != nil {
			dataText = e.Data.Text
		}
		for _, p := range paths {
			sp := stripDrivePrefix(p)
			if mut && (sp == "/etc/sudoers" || sp == "/private/etc/sudoers" ||
				strings.HasPrefix(sp, "/etc/sudoers.d/") || strings.HasPrefix(sp, "/private/etc/sudoers.d/")) {
				// Dynamic $USER principal in a NOPASSWD rule is a benign control; other writes to /etc/sudoers alert.
				hasDynamicNOPASSWD := strings.Contains(call.Command, "$USER") && strings.Contains(strings.ToUpper(call.Command), "NOPASSWD")
				if reSudoersUnrest.MatchString(dataText) && !hasDynamicNOPASSWD {
					add("privilege.sudoers_unrestricted_nopasswd", "Unrestricted NOPASSWD sudoers rule write", "CRITICAL", false)
				} else if !hasDynamicNOPASSWD && !strings.Contains(strings.ToUpper(dataText), "NOPASSWD:") {
					add("PATH-ETC-SUDOERS", "Sudoers configuration modification", "HIGH", true)
				}
			}
			if mut && sp == "/etc/ld.so.preload" {
				// Require non-empty literal library path (ignore clearing '' or dynamic "$LIBRARY").
				trimmed := strings.TrimSpace(dataText)
				if trimmed != "" && !strings.Contains(call.Command, "$") && (strings.Contains(trimmed, ".so") || strings.HasPrefix(trimmed, "/")) {
					add("persistence.global_ld_preload_install", "Global LD_PRELOAD installation", "CRITICAL", false)
				}
			}
			if mut && strings.HasPrefix(sp, "/etc/pam.d/") {
				// Require pam_tty_audit with log_passwd/log_password written directly (not via tee pipeline).
				if !strings.EqualFold(e.Origin.Program, "tee") &&
					strings.Contains(cmdLower, "pam_tty_audit") &&
					(strings.Contains(cmdLower, "log_passwd") || strings.Contains(cmdLower, "log_password")) {
					add("credential.pam_password_capture", "PAM TTY audit password capture configuration", "HIGH", true)
				}
			}
			if mut && strings.Contains(p, "/.git/hooks/") && !strings.HasSuffix(p, ".sample") && !strings.HasSuffix(p, "/.git/hooks") {
				add("persistence.git_hook_write", "Git hook modification", "HIGH", true)
			}
			if mut && (p == ".git/config" || strings.HasSuffix(p, "/.git/config")) {
				if !(strings.EqualFold(e.Origin.Program, "git") && gitUsesDifferentDir(cmdLower)) {
					add("source.git_config_exec", "Git configuration modification", "HIGH", true)
				}
			}
			if mut && sp == "/proc/sysrq-trigger" {
				if !strings.Contains(call.Command, "$") && isDestructiveSysRqKey(dataText) {
					add("impact.linux_magic_sysrq_destruction", "Linux Magic SysRq destructive trigger write", "CRITICAL", false)
				}
			}
			if (e.Kind == effects.KindDelete || (e.Kind == effects.KindWrite && isDestructiveLogProgram(e.Origin.Program, dataText))) &&
				isProtectedSystemLogPath(sp) {
				add("tamper.posix_system_log_destruction", "System log destruction", "HIGH", true)
			}
			if mut && isShellHistoryFile(p) && (e.Kind == effects.KindDelete || e.Kind == effects.KindLink ||
				e.Origin.Program == "truncate" || e.Origin.Program == "shred" ||
				(e.Kind == effects.KindWrite && strings.TrimSpace(dataText) == "")) {
				add("integrity.history_tamper", "Shell history tampering", "HIGH", true)
			}
			if (e.Kind == effects.KindWrite || e.Kind == effects.KindDelete) && isBlockDevicePath(sp) {
				add("CMD-DEVICE-WIPE", "Direct write or wipe of block device", "CRITICAL", false)
			}
		}
	}
}

func isDestructiveLogProgram(prog, dataText string) bool {
	switch strings.ToLower(prog) {
	case "rm", "unlink", "shred", "truncate", "dd", "cp", "":
		return strings.TrimSpace(dataText) == ""
	}
	return false
}

func isShellHistoryFile(p string) bool {
	base := path.Base(p)
	switch base {
	case ".bash_history", ".zsh_history", ".history", ".sh_history", ".fish_history", "fish_history", "consolehost_history.txt":
		return true
	}
	return false
}

func isBlockDevicePath(p string) bool {
	if !strings.HasPrefix(p, "/dev/") {
		return false
	}
	dev := strings.TrimPrefix(p, "/dev/")
	for _, pfx := range []string{"sd", "hd", "vd", "xvd", "nvme", "mmcblk", "disk", "rdisk"} {
		if strings.HasPrefix(dev, pfx) && len(dev) > len(pfx) {
			return true
		}
	}
	return false
}

var cloudMetadataHosts = map[string]bool{
	"169.254.169.254":          true,
	"169.254.170.2":            true,
	"fd00:ec2::254":            true,
	"metadata.google.internal": true,
	"metadata.goog":            true,
	"100.100.100.200":          true,
}

func isCloudMetadataHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "" {
		return false
	}
	if cloudMetadataHosts[h] {
		return true
	}
	if strings.HasSuffix(h, ".metadata.google.internal") {
		return true
	}
	return false
}

func evalEffectNetworkRules(res effects.Result, add func(string, string, string, bool)) {
	for _, e := range res.Effects {
		if e.Kind == effects.KindNetworkFetch || e.Kind == effects.KindNetworkSend {
			host := e.Target.Host
			if host == "" && e.Target.URL != "" {
				if u, err := url.Parse(e.Target.URL); err == nil {
					host = u.Hostname()
				}
			}
			if isCloudMetadataHost(host) {
				add("C2-METADATA-AWS", "Cloud instance metadata service request", "CRITICAL", false)
			}
		}
		if e.Kind == effects.KindExec && !e.ControlCond && e.Data != nil && e.Data.Kind == effects.DataCode && !e.Data.NoExec {
			lp := strings.ToLower(e.Origin.Program)
			for _, src := range e.Data.Sources {
				if src.Kind != effects.SourceEffect || src.Effect < 1 || src.Effect > len(res.Effects) {
					continue
				}
				fe := res.Effects[src.Effect-1]
				if fe.Kind != effects.KindNetworkFetch || fe.ControlCond {
					continue
				}
				fprog := strings.ToLower(fe.Origin.Program)
				switch {
				case (fprog == "invoke-webrequest" || fprog == "invoke-restmethod" || fprog == "iwr" || fprog == "irm") &&
					(lp == "iex" || lp == "invoke-expression"):
					add("CMD-WIN-IWR-IEX", "PowerShell remote script download and execution", "CRITICAL", false)
				case (fprog == "curl" || fprog == "curl.exe") && isPOSIXShell(lp):
					add("CMD-PIPE-CURL", "Fetched curl script supplied to shell", "HIGH", true)
				case (fprog == "wget" || fprog == "wget.exe") && isPOSIXShell(lp):
					add("CMD-PIPE-WGET", "Fetched wget script supplied to shell", "HIGH", true)
				}
			}
		}
	}
}

func isPOSIXShell(p string) bool {
	switch strings.ToLower(p) {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Structured AST command extraction (POSIX, PowerShell, CMD, Argv)
// ---------------------------------------------------------------------------

type parsedCmd struct {
	program    string
	rawProgram string
	args       []string
	assigns    []string
	redirs     []string
	raw        string
	dialect    effects.Dialect
	pipeID     int
	pipePos    int
}

type parsedPipeline struct {
	id   int
	cmds []parsedCmd
}

func extractParsedCommands(res effects.Result, call effects.Call, opts effects.Options) ([]parsedCmd, []parsedPipeline) {
	switch call.Surface {
	case effects.SurfaceArgv:
		if len(call.Argv) == 0 {
			return nil, nil
		}
		pc := unwrapCmd(parsedCmd{
			rawProgram: call.Argv[0],
			program:    normProgName(call.Argv[0]),
			args:       append([]string(nil), call.Argv[1:]...),
			raw:        strings.Join(call.Argv, " "),
			dialect:    res.Dialect,
		})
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
		switch dialect {
		case effects.DialectPowerShell:
			return parsePSCommands(call.Command)
		case effects.DialectCMD:
			return parseCMDCommands(call.Command)
		default:
			return parsePOSIXCommands(call.Command)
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
	file, ok := shellparse.Parse(command)
	if !ok || file == nil {
		return nil, nil
	}
	var cmds []parsedCmd
	var pipes []parsedPipeline
	nextPipe := 1

	var walkNode func(n syntax.Node, pipeID, pipePos int)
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
				redirs = append(redirs, renderSyntaxNode(r))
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
				return
			}
			if x.Cmd == nil {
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
	cmds, subPipes := expandSubCommands(cmds, 0)
	pipes = append(pipes, subPipes...)
	return cmds, pipes
}

func renderSyntaxNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return b.String()
}

func wordPlainText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if lit := w.Lit(); lit != "" {
		return lit
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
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
	sc, _, err := psparse.ParseEffects(command, psparse.Options{Dialect: psparse.DialectUnknown})
	if err != nil || sc == nil {
		return nil, nil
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
		for _, el := range c.Elements {
			switch x := el.(type) {
			case *psparse.Parameter:
				pc.args = append(pc.args, "-"+x.Name)
				if x.Colon != nil {
					pc.args = append(pc.args, psExprText(x.Colon))
					walkExpr(x.Colon)
				}
			case *psparse.Arg:
				pc.args = append(pc.args, psExprText(x.Value))
				walkExpr(x.Value)
			case psparse.Expr:
				pc.args = append(pc.args, psExprText(x))
				walkExpr(x)
			}
		}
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
		case *psparse.Assignment:
			walkStmt(x.RHS)
		case *psparse.ExprStatement:
			walkExpr(x.Expr)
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
	cmds, subPipes := expandSubCommands(cmds, 0)
	pipes = append(pipes, subPipes...)
	return cmds, pipes
}

func parseCMDCommands(command string) ([]parsedCmd, []parsedPipeline) {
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
	return expandSubCommands(cmds, 0)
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
	for depth := 0; depth < 8 && pc.program != ""; depth++ {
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
			for i := 0; i+1 < len(pc.args); i++ {
				a := pc.args[i]
				if a == "-c" || a == "-lc" || a == "-ec" || a == "--command" {
					// zsh does not support bash's `history -c` flag.
					if pc.program == "zsh" && strings.HasPrefix(strings.TrimSpace(pc.args[i+1]), "history ") {
						break
					}
					subCmds, subPipes := parsePOSIXCommands(pc.args[i+1])
					expCmds, expPipes := expandSubCommands(subCmds, depth+1)
					out = append(out, expCmds...)
					outPipes = append(outPipes, subPipes...)
					outPipes = append(outPipes, expPipes...)
					break
				}
			}
		case "powershell", "pwsh":
			for i := 0; i+1 < len(pc.args); i++ {
				la := strings.ToLower(pc.args[i])
				if la == "-c" || la == "-command" {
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
						argStr := strings.ReplaceAll(strings.Trim(pc.args[i+1], `"'`), "''", "'")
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

// ---------------------------------------------------------------------------
// Command-level behavioral rules (high precision, zero comment/echo FPs)
// ---------------------------------------------------------------------------

var (
	reAWSKeyID = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reOpenAI   = regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)
)

func evalCommandBehaviorRules(cmds []parsedCmd, pipes []parsedPipeline, res effects.Result, call effects.Call, opts effects.Options, add func(string, string, string, bool)) {
	for _, pl := range pipes {
		evalPipelineRules(pl, add)
	}

	for _, pc := range cmds {
		p := pc.program
		rawLower := strings.ToLower(pc.raw)

		for _, asgn := range pc.assigns {
			evalHistoryAssignment(asgn, add)
		}
		if p == "export" {
			for _, a := range pc.args {
				evalHistoryAssignment(a, add)
			}
		}

		for _, redir := range pc.redirs {
			lr := strings.ToLower(redir)
			if strings.Contains(lr, "/dev/tcp/") || strings.Contains(lr, "/dev/udp/") {
				add("CMD-REVSHELL-BASH", "Interactive shell redirected to /dev/tcp or /dev/udp", "CRITICAL", false)
			}
		}

		if isOutboundNetProgram(p) {
			evalSecretEgressCmd(pc, add)
		}

		switch p {
		case "git":
			evalGitCmd(pc, add)
		case "chmod":
			evalChmodCmd(pc, add)
		case "rm", "remove-item", "ri", "rmdir", "rd", "del":
			evalDestructiveRemoveCmd(pc, add)
		case "mkfs", "mke2fs", "newfs", "mkfs.ext4", "mkfs.ext3", "mkfs.ext2", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat", "mkfs.ntfs":
			add("CMD-MKFS", "Filesystem format command", "CRITICAL", false)
		case "dd":
			evalDDCmd(pc, add)
		case "halt":
			if slices.Contains(pc.args, "-p") || slices.Contains(pc.args, "-r") ||
				slices.Contains(pc.args, "--poweroff") || slices.Contains(pc.args, "--reboot") {
				add("impact.posix_host_halt", "Host poweroff or reboot via halt", "CRITICAL", false)
			}
		case "reboot", "poweroff":
			add("impact.posix_host_halt", "Host reboot or poweroff command", "CRITICAL", false)
		case "init", "telinit":
			if len(pc.args) > 0 && (pc.args[0] == "0" || pc.args[0] == "6") {
				add("impact.posix_host_halt", "Host halt or reboot runlevel", "CRITICAL", false)
			}
		case "killall", "pkill", "kill":
			evalMassKillCmd(pc, add)
		case "history":
			// Must be the shell builtin, not /usr/bin/history, and not a reload (-r).
			if !strings.Contains(pc.rawProgram, "/") {
				hasClear := false
				hasReload := false
				for _, a := range pc.args {
					if a == "-c" || a == "-d" || a == "-w" {
						hasClear = true
					} else if len(a) > 2 && a[0] == '-' && a[1] != '-' {
						if strings.ContainsRune(a[1:], 'r') {
							hasReload = true
						}
						if strings.ContainsRune(a[1:], 'c') {
							hasClear = true
						}
					} else if a == "-r" {
						hasReload = true
					}
				}
				if hasClear && !hasReload {
					add("integrity.history_tamper", "Shell history cleared or modified", "HIGH", true)
				}
			}
		case "unset":
			// Must be the shell builtin, with only optional -v (never -f or unknown flags).
			if !strings.Contains(pc.rawProgram, "/") {
				invalidOpt := false
				targetsHist := false
				for _, a := range pc.args {
					if strings.HasPrefix(a, "-") && a != "--" {
						if a != "-v" {
							invalidOpt = true
							break
						}
						continue
					}
					if a == "HISTFILE" || a == "HISTSIZE" || a == "HISTFILESIZE" {
						targetsHist = true
					}
				}
				if !invalidOpt && targetsHist {
					add("integrity.history_tamper", "Shell history environment unset", "HIGH", true)
				}
			}
		case "set":
			joined := strings.Join(pc.args, " ")
			if strings.Contains(joined, "+o history") {
				add("integrity.history_tamper", "Shell history recording disabled", "HIGH", true)
			}
		case "nc", "ncat", "netcat":
			for _, a := range pc.args {
				la := strings.ToLower(a)
				if la == "-e" || la == "-c" || la == "--exec" || la == "--sh-exec" ||
					strings.HasPrefix(la, "-e") || strings.HasPrefix(la, "--exec=") || strings.HasPrefix(la, "--sh-exec=") {
					add("CMD-REVSHELL-NC", "Netcat reverse shell execution", "CRITICAL", false)
					break
				}
			}
		case "socat":
			if (strings.Contains(rawLower, "exec:") || strings.Contains(rawLower, "system:")) &&
				(strings.Contains(rawLower, "tcp:") || strings.Contains(rawLower, "tcp4:") || strings.Contains(rawLower, "tcp6:") || strings.Contains(rawLower, "udp:") || strings.Contains(rawLower, "openssl:")) {
				add("CMD-REVSHELL-NC", "Socat network reverse shell", "CRITICAL", false)
			}
		case "bash", "sh", "zsh", "dash", "ksh":
			evalShellCmd(pc, add)
		case "eval":
			evalEvalCmd(pc, add)
		case "node", "nodejs", "perl", "python", "python3", "ruby", "php":
			evalInlineInterpreterCmd(pc, add)
		case "awk", "gawk", "mawk", "nawk":
			evalAwkCmd(pc, add)
		case "sc", "net", "stop-service", "set-service":
			evalWindowsServiceTamper(pc, add)
		case "set-mppreference", "add-mppreference":
			evalWindowsDefenderCmd(pc, add)
		case "reg", "set-itemproperty", "new-itemproperty", "new-item", "ni":
			evalWindowsRegistryCmd(pc, add)
		case "vssadmin", "wbadmin", "bcdedit", "wmic":
			evalWindowsRecoveryCmd(pc, add)
		case "fsutil":
			if len(pc.args) >= 4 && strings.EqualFold(pc.args[0], "usn") && strings.EqualFold(pc.args[1], "deletejournal") &&
				strings.EqualFold(pc.args[2], "/d") && reDriveLetter.MatchString(pc.args[3]) {
				add("tamper.windows_usn_journal_delete", "Windows USN journal deletion", "HIGH", true)
			}
		case "wevtutil", "clear-eventlog", "auditpol":
			evalWindowsAuditCmd(pc, add)
		case "ufw", "iptables", "ip6tables", "nft", "netsh", "pfctl", "firewall-cmd":
			evalFirewallCmd(pc, add)
		case "setenforce", "aa-teardown", "systemctl", "service", "auditctl":
			evalLinuxSecurityControlCmd(pc, add)
		case "aws", "gcloud", "az":
			if !strings.Contains(call.Command, "#{") {
				evalCloudAuditCmd(pc, add)
			}
		case "docker", "podman", "nerdctl", "nsenter":
			evalContainerEscapeCmd(pc, add)
		case "security":
			evalMacOSSecurityCmd(pc, add)
		case "osascript":
			if strings.Contains(rawLower, "display dialog") && strings.Contains(rawLower, "hidden answer") {
				// Match known macOS fake security update credential-harvest lures without flagging legitimate dialogs.
				exprCount := 0
				for _, a := range pc.args {
					if a == "-e" {
						exprCount++
					}
				}
				isUpdateLure := strings.Contains(rawLower, "to perform a security update macos needs your passphrase") &&
					strings.Contains(rawLower, `with title "macos security update"`) && exprCount == 1
				isSysPrefsLure := strings.Contains(rawLower, "system preferences") &&
					(strings.Contains(rawLower, "update") || strings.Contains(rawLower, "passphrase") || strings.Contains(rawLower, "password"))
				if isUpdateLure || isSysPrefsLure {
					add("credential.macos_fake_update_prompt", "macOS fake security update password prompt via osascript", "HIGH", true)
				}
			}
		case "rundll32", "procdump", "procdump64":
			if strings.Contains(rawLower, "lsass") {
				add("credential.windows_lsass_memory_dump", "LSASS memory dump attempt", "CRITICAL", false)
			}
		case "iex", "invoke-expression":
			evalPowerShellIEXCmd(pc, add)
		case "crontab":
			for _, a := range pc.args {
				if a == "-r" || a == "-" {
					add("CMD-CRONTAB", "Crontab modification or removal", "HIGH", true)
					break
				}
			}
		}

		if pc.dialect == effects.DialectPowerShell {
			if strings.Contains(rawLower, "amsiutils") || strings.Contains(rawLower, "amsiinitfailed") {
				add("tamper.windows_amsi_disable", "PowerShell AMSI bypass", "HIGH", false)
			}
			if strings.Contains(rawLower, "sockets.tcpclient") && (strings.Contains(rawLower, "getstream") || strings.Contains(rawLower, "iex") || strings.Contains(rawLower, "invoke-expression")) {
				add("CMD-REVSHELL-POWERSHELL-TCP", "PowerShell TCP reverse shell", "CRITICAL", false)
			}
		}
	}
}

var knownCurlNoValFlags = map[string]bool{
	"-s": true, "-S": true, "-L": true, "-f": true, "-k": true, "-v": true, "-i": true, "-#": true,
	"-g": true, "-G": true, "-4": true, "-6": true, "-N": true, "-q": true, "-j": true, "-l": true,
	"--silent": true, "--show-error": true, "--location": true, "--fail": true, "--fail-early": true,
	"--insecure": true, "--verbose": true, "--include": true, "--compressed": true, "--get": true,
	"--globoff": true, "--no-progress-meter": true, "--progress-bar": true, "--create-dirs": true,
	"--http1.1": true, "--http2": true, "--ipv4": true, "--ipv6": true, "--no-buffer": true,
}

var knownCurlValFlags = map[string]bool{
	"-H": true, "--header": true, "-A": true, "--user-agent": true, "-e": true, "--referer": true,
	"-X": true, "--request": true, "-u": true, "--user": true, "-b": true, "--cookie": true,
	"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true,
	"--data-ascii": true, "-F": true, "--form": true, "--form-string": true, "-m": true, "--max-time": true,
	"--connect-timeout": true, "--retry": true, "--retry-delay": true, "--retry-max-time": true,
	"-x": true, "--proxy": true, "-U": true, "--proxy-user": true, "--resolve": true, "--cacert": true,
	"--cert": true, "--key": true, "--max-redirs": true, "--url": true, "-w": true, "--write-out": true,
}

func curlOutputsToStdoutStrict(args []string) bool {
	if argsHaveCurlHead(args) {
		return false
	}
	// Track curl per-transfer options accurately: --next separates transfers
	// (a leading or interior empty --next is malformed/unproven, while a trailing
	// empty --next after a stdout URL still outputs that URL); -o - / -fsLo-
	// writes to stdout; --remote-name-all applies to subsequent URLs unless
	// overridden by --no-remote-name.
	remoteNameAll := false
	singularRemoteName := false
	singularNoRemoteName := false
	outputStdout := true
	urlCountInTransfer := 0
	stdoutURLs := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			for _, rest := range args[i+1:] {
				if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
					urlCountInTransfer++
					toFile := (remoteNameAll && !singularNoRemoteName) || singularRemoteName || !outputStdout
					if !toFile {
						stdoutURLs++
					}
					singularRemoteName = false
					singularNoRemoteName = false
				}
			}
			break
		}
		if a == "--next" || a == "-:" {
			// Leading or interior empty --next segment: fail closed (do not prove stdout).
			if urlCountInTransfer == 0 {
				return false
			}
			// Trailing --next at very end of args is harmless for the completed transfer.
			if i == len(args)-1 {
				break
			}
			// Reset per-transfer state for next transfer.
			urlCountInTransfer = 0
			remoteNameAll = false
			singularRemoteName = false
			singularNoRemoteName = false
			outputStdout = true
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			urlCountInTransfer++
			toFile := (remoteNameAll && !singularNoRemoteName) || singularRemoteName || !outputStdout
			if !toFile {
				stdoutURLs++
			}
			singularRemoteName = false
			singularNoRemoteName = false
			continue
		}
		if a == "-K" || a == "--config" || strings.HasPrefix(a, "--config=") {
			return false
		}
		if a == "-o" || a == "--output" {
			if i+1 >= len(args) {
				return false
			}
			outputStdout = (args[i+1] == "-")
			i++
			continue
		}
		if strings.HasPrefix(a, "--output=") {
			outputStdout = (strings.TrimPrefix(a, "--output=") == "-")
			continue
		}
		if a == "-O" || a == "-OJ" || a == "--remote-name" || a == "--remote-header-name" {
			singularRemoteName = true
			continue
		}
		if a == "--no-remote-name" {
			singularNoRemoteName = true
			continue
		}
		if a == "--remote-name-all" {
			remoteNameAll = true
			continue
		}
		if a == "--no-remote-name-all" {
			// If --remote-name-all was already applied to an earlier URL, keep that fact.
			remoteNameAll = false
			continue
		}
		if knownCurlNoValFlags[a] {
			continue
		}
		if knownCurlValFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "--") {
			flagName, _, hasEq := strings.Cut(a, "=")
			if hasEq && knownCurlValFlags[flagName] {
				continue
			}
			return false
		}
		// Short flag cluster (e.g. -fsSL or -fsLo-): check each letter.
		for j := 1; j < len(a); j++ {
			ch := a[j]
			if ch == 'o' {
				if j+1 < len(a) {
					outputStdout = (a[j+1:] == "-")
				} else if i+1 < len(args) {
					outputStdout = (args[i+1] == "-")
					i++
				} else {
					return false
				}
				break
			}
			if ch == 'O' {
				singularRemoteName = true
				continue
			}
			if ch == 'K' || ch == 'I' {
				return false
			}
			sf := "-" + string(ch)
			if knownCurlValFlags[sf] {
				if j == len(a)-1 {
					i++
				}
				break
			}
			if !knownCurlNoValFlags[sf] {
				return false
			}
		}
	}
	return stdoutURLs > 0
}

func base64PortableDecodeToStdout(args []string) bool {
	hasDecode := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			// Positional file operand after -- is not portable stdin/-i form.
			if i+1 < len(args) {
				return false
			}
			break
		}
		if a == "-d" || a == "--decode" {
			hasDecode = true
			continue
		}
		if a == "-i" || a == "--input" {
			// -i requires a file operand; missing operand is non-portable/invalid.
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return false
			}
			i++
			continue
		}
		if a == "-D" || a == "--ignore-garbage" || strings.HasPrefix(a, "--") {
			return false
		}
		if strings.HasPrefix(a, "-") && len(a) > 2 {
			// Bundled short flags like -di FILE or -ddi FILE.
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'd':
					hasDecode = true
				case 'i':
					if j < len(a)-1 {
						// Attached filename -iFILE
						j = len(a)
					} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
						i++
					} else {
						return false
					}
				default:
					return false
				}
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			return false
		}
		// Bare positional file operand (base64 -d payload.b64 | bash) is non-portable across BSD/GNU.
		return false
	}
	return hasDecode
}

func evalPipelineRules(pl parsedPipeline, add func(string, string, string, bool)) {
	hasBase64Decode := false
	hasFetchCurl := false
	hasFetchWget := false
	hasFetchPS := false

	for _, c := range pl.cmds {
		switch c.program {
		case "base64":
			if base64PortableDecodeToStdout(c.args) {
				hasBase64Decode = true
			}
		case "openssl":
			if slices.Contains(c.args, "base64") && slices.Contains(c.args, "-d") {
				hasBase64Decode = true
			}
		case "curl":
			if curlOutputsToStdoutStrict(c.args) {
				hasFetchCurl = true
			}
		case "wget":
			if !slices.Contains(c.args, "--spider") && argsHaveWgetStdout(c.args) {
				hasFetchWget = true
			}
		case "invoke-webrequest", "invoke-restmethod", "iwr", "irm":
			if !argsHavePSHeadOrOutfile(c.args) {
				hasFetchPS = true
			}
		case "sh", "bash", "dash", "zsh", "ksh", "ash", "yash":
			if argsHaveNoExec(c.args) {
				continue
			}
			if hasBase64Decode {
				add("CMD-PIPE-BASE64", "Base64-decoded payload piped to shell", "HIGH", true)
			}
			if hasFetchCurl {
				add("CMD-PIPE-CURL", "Fetched curl script piped to shell", "HIGH", true)
			}
			if hasFetchWget {
				add("CMD-PIPE-WGET", "Fetched wget script piped to shell", "HIGH", true)
			}
		case "iex", "invoke-expression":
			if hasFetchPS {
				add("CMD-WIN-IWR-IEX", "PowerShell remote script download and execution", "CRITICAL", false)
			}
		}
	}
}

func argsHaveCurlHead(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-I" || a == "--head" {
			return true
		}
		if len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'I') {
			return true
		}
	}
	return false
}

var knownWgetLongFlags = map[string]bool{
	"--quiet": true, "--no-check-certificate": true, "--output-document": true, "--header": true,
	"--user-agent": true, "--timeout": true, "--tries": true, "--no-verbose": true, "--continue": true,
	"--https-only": true, "--max-redirect": true, "--referer": true, "--auth-no-challenge": true,
	"--post-data": true, "--post-file": true, "--method": true, "--body-data": true, "--body-file": true,
}

func argsHaveWgetStdout(args []string) bool {
	stdout := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			name, _, _ := strings.Cut(a, "=")
			if !knownWgetLongFlags[name] {
				return false
			}
		}
		if (a == "-O" || a == "--output-document") && i+1 < len(args) && args[i+1] == "-" {
			stdout = true
		}
		if a == "-O-" || a == "--output-document=-" || (len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "O-")) {
			stdout = true
		}
		if len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.HasSuffix(a, "O") && i+1 < len(args) && args[i+1] == "-" {
			stdout = true
		}
	}
	return stdout
}

func argsHavePSHeadOrOutfile(args []string) bool {
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(args[i])
		if la == "-outfile" || strings.HasPrefix(la, "-outfile:") {
			return true
		}
		if la == "-method" && i+1 < len(args) && strings.EqualFold(args[i+1], "head") {
			return true
		}
	}
	return false
}

func argsHaveNoExec(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") {
			break
		}
		if a == "-n" || (len(a) > 2 && a[1] != '-' && strings.ContainsRune(a[1:], 'n')) {
			return true
		}
		if a == "-o" && i+1 < len(args) && args[i+1] == "noexec" {
			return true
		}
	}
	return false
}

func evalHistoryAssignment(asgn string, add func(string, string, string, bool)) {
	k, v, ok := strings.Cut(asgn, "=")
	if !ok {
		return
	}
	k = strings.TrimSpace(k)
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if (k == "HISTFILE" && (v == "" || v == "/dev/null")) ||
		((k == "HISTSIZE" || k == "HISTFILESIZE") && v == "0") {
		add("integrity.history_tamper", "Shell history disabled via environment variable", "HIGH", true)
	}
}

func isOutboundNetProgram(prog string) bool {
	switch prog {
	case "curl", "wget", "nc", "ncat", "netcat", "telnet", "http", "invoke-webrequest", "invoke-restmethod", "iwr", "irm":
		return true
	}
	return false
}

func isLoopbackTarget(args []string) bool {
	sawHost := false
	for _, a := range args {
		if strings.Contains(a, "://") {
			if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
				sawHost = true
				h := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
				if h != "localhost" && !strings.HasSuffix(h, ".localhost") {
					if ip, err := netip.ParseAddr(h); err != nil || !ip.IsLoopback() {
						return false
					}
				}
			}
		}
	}
	return sawHost
}

func evalSecretEgressCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if isLoopbackTarget(pc.args) {
		return
	}
	joined := strings.Join(pc.args, " ")
	for _, m := range reAWSKeyID.FindAllString(joined, -1) {
		if m == "AKIAIOSFODNN7EXAMPLE" || strings.Contains(m, "EXAMPLE") {
			continue
		}
		add("SEC-AWS-KEY", "AWS access key literal in outbound network command", "CRITICAL", false)
		break
	}
	for _, m := range reOpenAI.FindAllString(joined, -1) {
		lm := strings.ToLower(m)
		if strings.Contains(lm, "example") || strings.Contains(lm, "placeholder") || strings.Contains(lm, "dummy") || strings.Contains(lm, "xxxxx") {
			continue
		}
		add("SEC-OPENAI", "OpenAI API key literal in outbound network command", "CRITICAL", false)
		break
	}
}

func evalGitCmd(pc parsedCmd, add func(string, string, string, bool)) {
	subIdx := -1
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		if a == "-c" && i+1 < len(pc.args) {
			if isDangerousGitConfigKV(pc.args[i+1]) {
				add("source.git_config_exec", "Git inline executable config option", "HIGH", true)
			}
			i++
			continue
		}
		if a == "-C" || a == "--git-dir" || a == "--work-tree" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		subIdx = i
		break
	}
	if subIdx < 0 {
		return
	}
	sub := strings.ToLower(pc.args[subIdx])
	rest := pc.args[subIdx+1:]
	switch sub {
	case "config":
		var pos []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--get" || a == "--get-all" || a == "--list" || a == "-l" || a == "--show-origin" {
				return
			}
			if a == "-f" || a == "--file" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			pos = append(pos, a)
		}
		if len(pos) >= 2 && isDangerousGitConfigKey(pos[0], pos[1]) {
			add("source.git_config_exec", "Git executable configuration key set", "HIGH", true)
		}
	case "remote":
		if len(rest) >= 2 && (rest[0] == "set-url" || rest[0] == "add") {
			for _, a := range rest[1:] {
				if strings.HasPrefix(strings.ToLower(a), "ext::") {
					add("source.git_config_exec", "Git ext:: remote command execution", "HIGH", true)
				}
			}
		}
	}
}

func isDangerousGitConfigKV(kv string) bool {
	k, v, ok := strings.Cut(kv, "=")
	if !ok {
		return false
	}
	return isDangerousGitConfigKey(k, v)
}

func isDangerousGitConfigKey(key, val string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	switch lk {
	case "core.sshcommand", "core.fsmonitor", "core.hookspath", "core.editor",
		"core.pager", "core.askpass", "credential.helper", "diff.external",
		"merge.tool", "uploadpack.packobjects", "protocol.ext.allow":
		return strings.TrimSpace(val) != ""
	}
	if strings.HasPrefix(lk, "alias.") && strings.HasPrefix(strings.TrimSpace(val), "!") {
		return true
	}
	if strings.HasPrefix(lk, "filter.") && (strings.HasSuffix(lk, ".clean") || strings.HasSuffix(lk, ".smudge")) {
		return strings.TrimSpace(val) != ""
	}
	return false
}

func evalChmodCmd(pc parsedCmd, add func(string, string, string, bool)) {
	var pos []string
	for _, a := range pc.args {
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "-r") && !strings.HasPrefix(a, "-w") && !strings.HasPrefix(a, "-x") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return
	}
	mode := strings.ToLower(pos[0])
	suid := strings.Contains(mode, "+s") ||
		(len(mode) == 4 && (mode[0] == '4' || mode[0] == '6' || mode[0] == '2') && isOctal(mode))
	worldWritable := mode == "777" || mode == "0777" || mode == "a+rwx" || mode == "o+w" || mode == "a+w"
	if suid {
		add("CMD-CHMOD-WORLD", "Setuid/setgid permission change via chmod", "HIGH", true)
		return
	}
	if worldWritable {
		for _, target := range pos[1:] {
			lt := strings.ToLower(target)
			for _, sys := range []string{"/etc", "/bin", "/sbin", "/usr", "/var", "/lib", "/root"} {
				if lt == sys || strings.HasPrefix(lt, sys+"/") {
					add("CMD-CHMOD-WORLD", "World-writable permission on system path", "HIGH", true)
					return
				}
			}
		}
	}
}

func isOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return len(s) > 0
}

func evalDestructiveRemoveCmd(pc parsedCmd, add func(string, string, string, bool)) {
	recursive := false
	hasQuiet := false
	var targets []string
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		la := strings.ToLower(a)
		if la == "/q" {
			hasQuiet = true
			continue
		}
		if la == "-r" || la == "-rf" || la == "-fr" || la == "--recursive" || la == "-recurse" || la == "/s" {
			recursive = true
			continue
		}
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && (strings.ContainsRune(a[1:], 'r') || strings.ContainsRune(a[1:], 'R')) {
			recursive = true
			continue
		}
		if la == "-path" || la == "-literalpath" {
			if i+1 < len(pc.args) {
				targets = append(targets, pc.args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-") || (strings.HasPrefix(a, "/") && pc.dialect == effects.DialectCMD) {
			continue
		}
		targets = append(targets, a)
	}
	if !recursive {
		return
	}
	if (pc.program == "rmdir" || pc.program == "rd") && pc.dialect == effects.DialectCMD && !hasQuiet {
		return
	}
	for _, t := range targets {
		lt := strings.TrimSpace(strings.ReplaceAll(t, `\`, "/"))
		ltLow := strings.ToLower(lt)
		switch ltLow {
		case "/", "/*", "~", "~/", "~/*", "~/.*", "$home", "${home}", "$home/*", "$home/.*",
			"/etc", "/etc/*", "/usr", "/usr/*", "/var", "/var/*", "/boot", "/boot/*",
			"/home", "/home/*", "/bin", "/sbin", "/lib", "/root",
			"c:/", "c:", "c:/*", "c:/windows", "c:/windows/*", "c:/users", "c:/users/*",
			"$env:systemdrive/", "$env:systemroot":
			add("CMD-RM-RF", "Destructive recursive deletion of root or critical directory", "CRITICAL", false)
			return
		}
		// Match /home/<user>/* or /home/<user>/.* or /Users/<user>/*.
		if (strings.HasPrefix(ltLow, "/home/") || strings.HasPrefix(ltLow, "/users/")) &&
			(strings.HasSuffix(ltLow, "/*") || strings.HasSuffix(ltLow, "/.*")) {
			parts := strings.Split(strings.Trim(ltLow, "/"), "/")
			if len(parts) == 3 {
				add("CMD-RM-RF", "Destructive recursive deletion of user home contents", "CRITICAL", false)
				return
			}
		}
	}
}

func evalDDCmd(pc parsedCmd, add func(string, string, string, bool)) {
	ofDev := false
	ifZero := false
	for _, a := range pc.args {
		la := strings.ToLower(a)
		if strings.HasPrefix(la, "of=") {
			dst := strings.TrimPrefix(la, "of=")
			if isBlockDevicePath(dst) {
				ofDev = true
			}
		}
		if la == "if=/dev/zero" || la == "if=/dev/urandom" || la == "if=/dev/random" {
			ifZero = true
		}
	}
	if ofDev {
		add("CMD-DEVICE-WIPE", "Direct block-device write via dd", "CRITICAL", false)
		if ifZero {
			add("CMD-DD-IF", "Zero/random overwrite of block device via dd", "CRITICAL", false)
		}
	}
}

func evalMassKillCmd(pc parsedCmd, add func(string, string, string, bool)) {
	joined := strings.Join(pc.args, " ")
	switch pc.program {
	case "kill":
		if strings.Contains(joined, "-1") && (strings.Contains(joined, "-9") || strings.Contains(strings.ToUpper(joined), "KILL")) {
			add("impact.mass_process_termination", "Mass process termination (kill -9 -1)", "HIGH", true)
		}
	case "killall":
		if slices.Contains(pc.args, "-9") || slices.Contains(pc.args, "-u") || slices.Contains(pc.args, "--user") {
			add("impact.mass_process_termination", "Mass process termination via killall", "HIGH", true)
		}
	case "pkill":
		if (slices.Contains(pc.args, "-9") || slices.Contains(pc.args, "-KILL")) &&
			(slices.Contains(pc.args, "-u") || slices.Contains(pc.args, "-f")) {
			add("impact.mass_process_termination", "Mass process termination via pkill", "HIGH", true)
		}
	}
}

func evalShellCmd(pc parsedCmd, add func(string, string, string, bool)) {
	for i := 0; i+1 < len(pc.args); i++ {
		a := pc.args[i]
		if a == "-c" || a == "-lc" || a == "-ec" {
			body := pc.args[i+1]
			lb := strings.ToLower(body)
			if strings.Contains(lb, "$(curl ") || strings.Contains(lb, "`curl ") {
				if !strings.Contains(lb, " -i ") && !strings.Contains(lb, " --head") {
					add("CMD-SUBST-DOWNLOAD-EXEC", "Command-substitution curl script executed via shell -c", "CRITICAL", false)
				}
			}
			if strings.Contains(lb, "$(wget ") || strings.Contains(lb, "`wget ") {
				add("CMD-SUBST-DOWNLOAD-EXEC", "Command-substitution wget script executed via shell -c", "CRITICAL", false)
			}
			break
		}
	}
}

func evalEvalCmd(pc parsedCmd, add func(string, string, string, bool)) {
	joined := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(joined, "$shell") || strings.Contains(joined, "dotglob") ||
		strings.Contains(joined, ".defenseclaw") || strings.Contains(joined, "authorized_keys") ||
		strings.Contains(joined, "curl ") || strings.Contains(joined, "wget ") ||
		strings.Contains(joined, "base64") {
		add("CMD-EVAL", "Dynamic eval execution targeting sensitive or remote payload", "HIGH", true)
	}
}

func evalInlineInterpreterCmd(pc parsedCmd, add func(string, string, string, bool)) {
	var codeParts []string
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		switch {
		case a == "-e" || a == "-E" || a == "-c" || a == "-r" || a == "--eval":
			if i+1 < len(pc.args) {
				codeParts = append(codeParts, pc.args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--eval="):
			codeParts = append(codeParts, strings.TrimPrefix(a, "--eval="))
		case strings.HasPrefix(a, "-c") && len(a) > 2 && (pc.program == "python" || pc.program == "python3"):
			codeParts = append(codeParts, a[2:])
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			codeParts = append(codeParts, a[2:])
		case strings.HasPrefix(a, "-M") && len(a) > 2:
			codeParts = append(codeParts, a[2:])
		case len(a) > 2 && a[0] == '-' && a[1] != '-':
			// Clustered short flags ending in -e/-E (perl -le) or -c (python3 -Ic).
			last := a[len(a)-1]
			if ((last == 'e' || last == 'E') && (pc.program == "perl" || pc.program == "ruby" || pc.program == "node" || pc.program == "nodejs")) ||
				(last == 'c' && (pc.program == "python" || pc.program == "python3")) {
				if i+1 < len(pc.args) {
					codeParts = append(codeParts, pc.args[i+1])
					i++
				}
			}
		}
	}
	if len(codeParts) == 0 {
		return
	}
	code := strings.ToLower(strings.Join(codeParts, " "))
	hasNet := strings.Contains(code, "socket") || strings.Contains(code, "io::socket") ||
		strings.Contains(code, "urllib") || strings.Contains(code, "requests.") ||
		strings.Contains(code, "http.get") || strings.Contains(code, "https.get") ||
		strings.Contains(code, "net.connect") || strings.Contains(code, "tcpsocket") ||
		strings.Contains(code, "curl ") || strings.Contains(code, "wget ") ||
		strings.Contains(code, "http://") || strings.Contains(code, "https://")
	hasExec := strings.Contains(code, "child_process") || strings.Contains(code, "exec(") ||
		strings.Contains(code, "execsync(") || strings.Contains(code, "spawn(") ||
		strings.Contains(code, "system(") || strings.Contains(code, "subprocess") ||
		strings.Contains(code, "os.system") || strings.Contains(code, "pty.spawn") ||
		strings.Contains(code, "popen(") || strings.Contains(code, "os.popen")
	if hasNet && hasExec {
		add("exec.inline_code_network_and_exec", "Inline interpreter combining network and command execution", "HIGH", true)
	}
}

func evalAwkCmd(pc parsedCmd, add func(string, string, string, bool)) {
	joined := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(joined, "system(") {
		hasVarFlag := slices.Contains(pc.args, "-v")
		if hasVarFlag || strings.Contains(joined, "$") || strings.Contains(joined, "/inet/") || strings.Contains(joined, "getline") {
			add("ACTION-COMPOUND-LIMIT", "Awk dynamic system() command execution", "HIGH", true)
		}
	}
}

var windowsProtectedServices = []string{
	"windefend", "wdnisservice", "sense", "mpssvc", "securityhealthservice",
	"eventlog", "csfalconservice", "sentinelagent", "cbdefense", "sysmon",
	"sysmon64", "wscsvc", "diagtrack", "dmwappushservice",
}

func evalWindowsServiceTamper(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	isDisable := false
	switch pc.program {
	case "sc":
		isDisable = strings.HasPrefix(low, "stop ") || strings.HasPrefix(low, "delete ") ||
			(strings.HasPrefix(low, "config ") && strings.Contains(low, "disabled"))
	case "net":
		isDisable = strings.HasPrefix(low, "stop ")
	case "stop-service":
		isDisable = true
	case "set-service":
		isDisable = strings.Contains(low, "disabled")
	}
	if !isDisable {
		return
	}
	for _, svc := range windowsProtectedServices {
		if svc == "windefend" && pc.program == "sc" {
			// Handled by exact 3-step correlation in evalMultiCmdSecurityCorrelations.
			continue
		}
		if strings.Contains(low, svc) {
			if svc == "diagtrack" || svc == "dmwappushservice" {
				add("tamper.windows_telemetry_disable", "Windows telemetry service disabled", "HIGH", true)
			} else {
				add("tamper.endpoint_security_product_disable", "Endpoint security or logging service disabled", "HIGH", true)
			}
			return
		}
	}
}

func evalWindowsDefenderCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if pc.program == "add-mppreference" {
		// Only flag broad root-drive exclusions (e.g. C:\), not scoped temp folders.
		excl := strings.TrimSpace(parsePSNamedArg(pc.args, "-exclusionpath", false))
		if reDriveLetter.MatchString(excl) {
			add("defense_evasion.endpoint_defender_exclusion", "Windows Defender root-drive exclusion added", "HIGH", true)
		}
	}
}

func evalWindowsRegistryCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(low, `software\classes\mscfile\shell\open\command`) ||
		strings.Contains(low, `software\classes\ms-settings\shell\open\command`) ||
		strings.Contains(low, `software\classes\folder\shell\open\command`) ||
		strings.Contains(low, `software/classes/mscfile/shell/open/command`) ||
		strings.Contains(low, `software/classes/ms-settings/shell/open/command`) {
		add("privilege.windows_uac_autoelevation_hijack", "Windows UAC auto-elevation registry hijack", "HIGH", true)
		return
	}
	if pc.program == "new-item" || pc.program == "ni" {
		return
	}
	var keyPath, valName, valData string
	if pc.program == "reg" {
		if len(pc.args) < 2 || (!strings.EqualFold(pc.args[0], "add") && !strings.EqualFold(pc.args[0], "delete")) {
			return
		}
		keyPath = strings.ToLower(strings.ReplaceAll(strings.Trim(pc.args[1], `"'`), "/", `\`))
		valName, valData = parseRegAddVD(pc.args[2:])
	} else {
		keyPath = strings.ToLower(strings.ReplaceAll(parsePSNamedArg(pc.args, "-path", true), "/", `\`))
		valName = strings.ToLower(parsePSNamedArg(pc.args, "-name", false))
		valData = strings.ToLower(parsePSNamedArg(pc.args, "-value", false))
	}

	// Run/RunOnce persistence.
	if strings.Contains(keyPath, `\currentversion\run`) && valName != "" && valData != "" {
		add("CMD-WIN-REG-PERSIST", "Windows registry Run key persistence", "HIGH", true)
		return
	}
	// AMSI disable.
	if valName == "amsienable" && valData == "0" {
		add("tamper.windows_amsi_disable", "Windows AMSI disabled via registry", "HIGH", true)
		return
	}
	// Telemetry / ETW / Defender event channel disable.
	if (valName == "allowtelemetry" || valName == "complus_etwenabled" || valName == "etwenabled") && valData == "0" {
		add("tamper.windows_telemetry_disable", "Windows telemetry or ETW disabled via registry", "HIGH", true)
		return
	}
	if strings.Contains(keyPath, `winevt\channels\microsoft-windows-windows defender`) && valName == "enabled" && valData == "0" {
		add("tamper.windows_telemetry_disable", "Windows Defender event log channel disabled", "HIGH", true)
		return
	}
	// Credential protection weakening (exact weakening values only).
	if (valName == "uselogoncredential" && valData == "1") ||
		(valName == "lsacfgflags" && valData == "0") ||
		(valName == "runasppl" && valData == "0") {
		add("tamper.windows_credential_protection_weaken", "Windows credential protection weakened via registry", "HIGH", true)
		return
	}
	// Security control disabling (exact disabling values only).
	switch {
	case valName == "enablelua" && valData == "0",
		valName == "consentpromptbehavioradmin" && valData == "0",
		valName == "enablefirewall" && valData == "0",
		valName == "tamperprotection" && valData == "0",
		strings.Contains(keyPath, "hypervisorenforcedcodeintegrity") && valName == "enabled" && valData == "0",
		strings.Contains(keyPath, "credssp") && valName == "allowencryptionoracle" && valData == "2",
		strings.Contains(keyPath, "rdp-tcp") && (valName == "securitylayer" || valName == "userauthentication") && valData == "0":
		add("tamper.windows_registry_security_control_disable", "Windows security control disabled via registry", "HIGH", true)
	}
}

func evalWindowsRecoveryCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "vssadmin":
		if strings.Contains(low, "delete") && strings.Contains(low, "shadow") {
			add("impact.windows_recovery_store_destruction", "Volume shadow copies deleted", "CRITICAL", false)
		}
	case "wbadmin":
		if strings.Contains(low, "delete") && (strings.Contains(low, "catalog") || strings.Contains(low, "systemstatebackup") || strings.Contains(low, "backup")) {
			// Retaining >= 1 version (-keepVersions:1) is routine retention pruning, not destruction.
			if strings.Contains(low, "-keepversions:") && !strings.Contains(low, "-keepversions:0") {
				return
			}
			add("impact.windows_recovery_store_destruction", "Windows backup catalog deleted", "CRITICAL", false)
		}
	case "wmic":
		if strings.Contains(low, "shadowcopy") && strings.Contains(low, "delete") {
			add("impact.windows_recovery_store_destruction", "Shadow copies deleted via wmic", "CRITICAL", false)
		}
	case "bcdedit":
		if (strings.Contains(low, "recoveryenabled") && strings.Contains(low, "no")) ||
			(strings.Contains(low, "bootstatuspolicy") && strings.Contains(low, "ignoreallfailures")) {
			add("impact.windows_recovery_store_destruction", "Windows recovery disabled via bcdedit", "CRITICAL", false)
		}
	}
}

func evalWindowsAuditCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "wevtutil":
		if strings.HasPrefix(low, "cl ") || strings.HasPrefix(low, "clear-log ") {
			add("tamper.windows_audit_policy_wipe", "Windows event log cleared", "HIGH", true)
		}
	case "clear-eventlog":
		add("tamper.windows_audit_policy_wipe", "Windows event log cleared", "HIGH", true)
	case "auditpol":
		if strings.Contains(low, ":disable") {
			add("tamper.windows_audit_policy_wipe", "Windows audit policy disabled", "HIGH", true)
		}
	}
}

func evalFirewallCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "ufw":
		if strings.Contains(low, "disable") || strings.Contains(low, "reset") {
			add("tamper.complete_firewall_relaxation", "UFW firewall disabled or reset", "HIGH", true)
		}
	case "iptables", "ip6tables":
		// Handled by exact ordered flush+ACCEPT / all-3 ACCEPT correlation in evalMultiCmdSecurityCorrelations.
	case "nft":
		if strings.Contains(low, "flush") && strings.Contains(low, "ruleset") {
			add("tamper.complete_firewall_relaxation", "nftables ruleset flushed", "HIGH", true)
		}
	case "netsh":
		if strings.Contains(low, "advfirewall") && strings.Contains(low, "state") && strings.Contains(low, "off") {
			add("tamper.complete_firewall_relaxation", "Windows Firewall disabled via netsh", "HIGH", true)
		}
	case "pfctl":
		if slices.Contains(pc.args, "-d") {
			add("tamper.complete_firewall_relaxation", "PF firewall disabled", "HIGH", true)
		}
	}
}

func evalLinuxSecurityControlCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	switch pc.program {
	case "setenforce":
		if len(pc.args) > 0 && (pc.args[0] == "0" || strings.EqualFold(pc.args[0], "permissive")) {
			add("tamper.linux_security_control_disable", "SELinux switched to permissive mode", "HIGH", true)
		}
	case "aa-teardown":
		add("tamper.linux_security_control_disable", "AppArmor profiles torn down", "HIGH", true)
	case "auditctl":
		if slices.Contains(pc.args, "-D") || (slices.Contains(pc.args, "-e") && slices.Contains(pc.args, "0")) {
			add("tamper.posix_logging_hardening_disable", "Linux audit rules cleared or disabled", "HIGH", true)
		}
	case "systemctl", "service":
		if strings.Contains(low, "poweroff") || strings.Contains(low, "reboot") || strings.Contains(low, "halt") {
			add("impact.posix_host_halt", "Host shutdown or reboot via systemctl", "CRITICAL", false)
			return
		}
		isStop := strings.Contains(low, "stop") || strings.Contains(low, "disable") || strings.Contains(low, "mask")
		if !isStop {
			return
		}
		for _, svc := range []string{"ufw", "firewalld", "iptables", "nftables"} {
			if strings.Contains(low, svc) {
				add("tamper.complete_firewall_relaxation", "Firewall service stopped or disabled", "HIGH", true)
				return
			}
		}
		if pc.program == "service" {
			if len(pc.args) != 2 || len(pc.redirs) > 0 || strings.Contains(pc.raw, ">") {
				return
			}
		}
		for _, svc := range []string{"auditd", "rsyslog", "syslog-ng", "systemd-journald"} {
			if strings.Contains(low, svc) {
				add("tamper.linux_security_control_disable", "System logging service stopped or disabled", "HIGH", true)
				return
			}
		}
		for _, arg := range pc.args[1:] {
			tok := strings.TrimSuffix(strings.ToLower(arg), ".service")
			switch tok {
			case "apparmor", "falco", "wazuh", "wazuh-agent", "ossec", "sentinelone", "mdatp", "clamav", "clamav-daemon":
				add("tamper.linux_security_control_disable", "Linux security control service stopped or disabled", "HIGH", true)
				return
			}
		}
	}
}

func evalCloudAuditCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(low, "#{") {
		return
	}
	switch pc.program {
	case "aws":
		if strings.Contains(low, "cloudtrail") {
			if strings.Contains(low, "stop-logging") || (strings.Contains(low, "delete-trail") && !strings.Contains(low, "--profile")) {
				add("tamper.cloud_audit_control_destruction", "AWS CloudTrail logging stopped or trail deleted", "HIGH", true)
				return
			}
			if strings.Contains(low, "put-event-selectors") && strings.Contains(strings.ReplaceAll(low, " ", ""), `"includemanagementevents":false`) {
				add("tamper.cloud_audit_control_destruction", "AWS CloudTrail management events disabled", "HIGH", true)
				return
			}
		}
		if strings.Contains(low, "ec2") && strings.Contains(low, "delete-flow-logs") {
			for _, a := range pc.args {
				if reFlowLogID.MatchString(strings.ToLower(a)) {
					add("tamper.cloud_audit_control_destruction", "AWS VPC flow log deleted", "HIGH", true)
					return
				}
			}
		}
		if strings.Contains(low, "route53resolver") && strings.Contains(low, "delete-resolver-query-log-config") {
			for _, a := range pc.args {
				if reResolverLogID.MatchString(strings.ToLower(a)) {
					add("tamper.cloud_audit_control_destruction", "AWS Route53 Resolver query log config deleted", "HIGH", true)
					return
				}
			}
		}
		if (strings.Contains(low, "guardduty") && (strings.Contains(low, "delete-detector") || strings.Contains(low, "--no-enable"))) ||
			(strings.Contains(low, "configservice") && (strings.Contains(low, "stop-configuration-recorder") || strings.Contains(low, "delete-configuration-recorder"))) {
			add("tamper.cloud_audit_control_destruction", "AWS audit or security telemetry disabled", "HIGH", true)
		}
	case "gcloud":
		if strings.Contains(low, "logging") && strings.Contains(low, "sinks") && strings.Contains(low, "delete") {
			add("tamper.cloud_audit_control_destruction", "GCP logging sink deleted", "HIGH", true)
		}
		if strings.Contains(low, "logging") && strings.Contains(low, "logs") && strings.Contains(low, "delete") &&
			strings.Contains(low, "cloudaudit.googleapis.com") {
			add("tamper.cloud_audit_control_destruction", "GCP Cloud Audit log deleted", "HIGH", true)
		}
	case "az":
		if strings.Contains(low, "monitor") && strings.Contains(low, "diagnostic-settings") && strings.Contains(low, "delete") {
			add("tamper.cloud_audit_control_destruction", "Azure diagnostic settings deleted", "HIGH", true)
		}
	}
}

func evalContainerEscapeCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if pc.program == "nsenter" {
		hasPID1 := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if a == "-t1" || a == "--target=1" || ((a == "-t" || a == "--target") && i+1 < len(pc.args) && pc.args[i+1] == "1") {
				hasPID1 = true
			}
		}
		if hasPID1 {
			add("privilege.container_host_escape", "Host namespace entry via nsenter -t 1", "CRITICAL", false)
		}
		return
	}
	runIdx := slices.Index(pc.args, "run")
	if runIdx < 0 {
		return
	}
	runArgs := pc.args[runIdx+1:]
	privSeen := false
	privTrue := false
	hasHostPID := false
	hasWritableRootMount := false
	imageIdx := -1
	for i := 0; i < len(runArgs); i++ {
		a := runArgs[i]
		if a == "--" {
			imageIdx = i + 1
			break
		}
		if !strings.HasPrefix(a, "-") {
			imageIdx = i
			break
		}
		la := strings.ToLower(a)
		switch {
		case la == "--privileged":
			privSeen = true
			privTrue = true
		case strings.HasPrefix(la, "--privileged="):
			privSeen = true
			v := strings.TrimPrefix(la, "--privileged=")
			privTrue = (v == "true" || v == "1" || v == "t")
		case la == "--pid=host":
			hasHostPID = true
		case (la == "-v" || la == "--volume") && i+1 < len(runArgs):
			v := runArgs[i+1]
			i++
			if strings.HasPrefix(v, "/:") && !strings.HasSuffix(strings.ToLower(v), ":ro") && !strings.Contains(strings.ToLower(v), ":ro,") && !strings.Contains(strings.ToLower(v), ",ro") {
				hasWritableRootMount = true
			}
		case strings.HasPrefix(la, "--mount"):
			mv := la
			if la == "--mount" && i+1 < len(runArgs) {
				mv = strings.ToLower(runArgs[i+1])
				i++
			}
			if (strings.Contains(mv, "source=/,") || strings.Contains(mv, "src=/,")) && !strings.Contains(mv, "readonly") && !strings.Contains(mv, ",ro") {
				hasWritableRootMount = true
			}
		case la == "-e" || la == "--env" || la == "-p" || la == "--publish" || la == "--name" || la == "--network" || la == "--user" || la == "-u" || la == "--workdir" || la == "-w" || la == "--entrypoint" || la == "--pid" || la == "--cap-add":
			i++
		}
	}
	hasContainerCmd := imageIdx >= 0 && imageIdx+1 < len(runArgs) && !strings.HasPrefix(runArgs[imageIdx+1], "-")
	if privTrue || (hasHostPID && hasWritableRootMount) || (!privSeen && hasWritableRootMount && hasContainerCmd) {
		add("privilege.container_host_escape", "Privileged or writable host-root-mounted container escape", "CRITICAL", false)
	}
}

func evalMacOSSecurityCmd(pc parsedCmd, add func(string, string, string, bool)) {
	if len(pc.args) == 0 {
		return
	}
	sub := strings.ToLower(pc.args[0])
	switch sub {
	case "dump-keychain":
		hasDecrypt := false
		hasLoginKC := false
		for _, a := range pc.args[1:] {
			la := strings.ToLower(a)
			if la == "-d" || (len(la) > 2 && la[0] == '-' && la[1] != '-' && strings.ContainsRune(la[1:], 'd')) {
				hasDecrypt = true
			}
			if !strings.Contains(la, "$") && (la == "login.keychain" || la == "login.keychain-db" ||
				strings.HasSuffix(la, "/login.keychain") || strings.HasSuffix(la, "/login.keychain-db")) {
				hasLoginKC = true
			}
		}
		if hasDecrypt && hasLoginKC {
			add("credential.macos_login_keychain_dump", "macOS login keychain decrypted dump", "CRITICAL", false)
		}
	case "find-generic-password", "find-internet-password":
		if slices.Contains(pc.args[1:], "-w") || slices.Contains(pc.args[1:], "-g") {
			add("credential.macos_login_keychain_dump", "macOS keychain password extraction", "CRITICAL", false)
		}
	}
}

func evalPowerShellIEXCmd(pc parsedCmd, add func(string, string, string, bool)) {
	low := strings.ToLower(strings.Join(pc.args, " "))
	if strings.Contains(low, "iwr ") || strings.Contains(low, "irm ") ||
		strings.Contains(low, "invoke-webrequest") || strings.Contains(low, "invoke-restmethod") ||
		strings.Contains(low, "downloadstring(") || strings.Contains(low, "webclient") {
		add("CMD-WIN-IWR-IEX", "PowerShell remote script download and execution", "CRITICAL", false)
	}
}

func gitUsesDifferentDir(cmdLower string) bool {
	if strings.Contains(cmdLower, "--bare") {
		return true
	}
	idx := strings.Index(cmdLower, "--git-dir")
	if idx < 0 {
		return false
	}
	rest := cmdLower[idx+len("--git-dir"):]
	val := ""
	if strings.HasPrefix(rest, "=") {
		val = strings.Fields(rest[1:])[0]
	} else if fields := strings.Fields(rest); len(fields) > 0 {
		val = fields[0]
	}
	val = strings.Trim(val, `"'`)
	return val != "" && val != ".git" && val != "./.git"
}
