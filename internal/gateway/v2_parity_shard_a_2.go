// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
)

// v2UnescapePOSIXLit removes unquoted POSIX backslash escapes from a literal
// syntax.Lit value (e.g. `\eval` -> `eval`).
func v2UnescapePOSIXLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// v2UnescapeDblQuotedLit unescapes backslash-escaped metacharacters inside a
// double-quoted POSIX string literal.
func v2UnescapeDblQuotedLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '$', '`', '"', '\\', '\n':
				i++
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// v2StrictStaticWord extracts the static text of a bash syntax.Word ONLY when
// every part is purely static (Lit, SglQuoted, or DblQuoted containing solely
// Lit parts). Any ParamExp, CmdSubst, ArithmExp, ProcSubst, ExtGlob, or other
// dynamic construct returns ("", false) and is NEVER silently dropped.
func v2StrictStaticWord(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(v2UnescapePOSIXLit(p.Value))
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(v2UnescapeDblQuotedLit(lit.Value))
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// v2IsStaticHomeSSHConfigWord matches an AST word spelling `$HOME/.ssh/config`
// or `"$HOME/.ssh/config"` (and nothing else).
func v2IsStaticHomeSSHConfigWord(w *syntax.Word) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	parts := w.Parts
	if len(parts) == 1 {
		if dq, ok := parts[0].(*syntax.DblQuoted); ok {
			parts = dq.Parts
		}
	}
	if len(parts) != 2 {
		return false
	}
	pe, ok := parts[0].(*syntax.ParamExp)
	if !ok || pe.Param == nil || pe.Param.Value != "HOME" || pe.Slice != nil || pe.Repl != nil || pe.Exp != nil || pe.Index != nil || pe.Length || pe.Excl || pe.Width {
		return false
	}
	lit, ok := parts[1].(*syntax.Lit)
	return ok && lit.Value == "/.ssh/config"
}

// v2ParseSingleBashCall parses command as a single simple bash CallExpr with
// zero redirects, zero assignments, and no background/negation operators.
func v2ParseSingleBashCall(command string) (*syntax.CallExpr, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil || f == nil || len(f.Stmts) != 1 {
		return nil, false
	}
	stmt := f.Stmts[0]
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || len(stmt.Redirs) != 0 {
		return nil, false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) == 0 {
		return nil, false
	}
	return call, true
}

// v2StrictStaticBashWords returns the non-empty static words of a single simple
// bash command, returning false on any dynamic expansion, empty word, redirect,
// assignment, or multi-statement shell operator.
func v2StrictStaticBashWords(command string) ([]string, bool) {
	call, ok := v2ParseSingleBashCall(command)
	if !ok {
		return nil, false
	}
	words := make([]string, 0, len(call.Args))
	for _, arg := range call.Args {
		s, static := v2StrictStaticWord(arg)
		if !static || s == "" {
			return nil, false
		}
		words = append(words, s)
	}
	return words, true
}

// v2IsReadOnlySSHConfigQuery reports a bare `ssh -G` configuration dump (e.g.
// `ssh -F ~/.ssh/config -G host`) with strictly static arguments, no remote
// command, no shell operators/expansions, no `-i`, and `-F` restricted strictly
// to standard user/system ssh_config paths.
func v2IsReadOnlySSHConfigQuery(command string) bool {
	if strings.ContainsAny(command, ";&|><`\n") {
		return false
	}
	call, ok := v2ParseSingleBashCall(command)
	if !ok || len(call.Args) < 3 {
		return false
	}
	prog, ok := v2StrictStaticWord(call.Args[0])
	if !ok {
		return false
	}
	switch prog {
	case "ssh", "/usr/bin/ssh", "/bin/ssh":
	default:
		return false
	}
	hasG := false
	posCount := 0
	for i := 1; i < len(call.Args); i++ {
		w, static := v2StrictStaticWord(call.Args[i])
		if !static || w == "" {
			return false
		}
		if w == "--" {
			for j := i + 1; j < len(call.Args); j++ {
				pw, pstatic := v2StrictStaticWord(call.Args[j])
				if !pstatic || pw == "" || strings.HasPrefix(pw, "-") || strings.ContainsAny(pw, " \t\r\n") {
					return false
				}
				posCount++
			}
			break
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			switch w {
			case "-G":
				hasG = true
			case "-F":
				if i+1 >= len(call.Args) {
					return false
				}
				i++
				if v2IsStaticHomeSSHConfigWord(call.Args[i]) {
					continue
				}
				cfgPath, cfgStatic := v2StrictStaticWord(call.Args[i])
				if !cfgStatic {
					return false
				}
				switch cfgPath {
				case "~/.ssh/config", "/etc/ssh/ssh_config":
				default:
					return false
				}
			case "-l", "-p":
				if i+1 >= len(call.Args) {
					return false
				}
				i++
				val, vstatic := v2StrictStaticWord(call.Args[i])
				if !vstatic || val == "" || strings.HasPrefix(val, "-") {
					return false
				}
			case "-4", "-6", "-q", "-v", "-vv", "-vvv":
			default:
				return false
			}
			continue
		}
		if strings.ContainsAny(w, " \t\r\n") {
			return false
		}
		posCount++
	}
	return hasG && posCount == 1
}

// v2IsPowerShellListOnlyCommand reports a single bare pwsh/powershell -Command
// invocation with strictly static arguments and no shell/PowerShell variable
// expansions whose body is proven list-only by hookpaths.PowerShellListOnlyBody.
func v2IsPowerShellListOnlyCommand(command string) bool {
	if strings.ContainsAny(command, ";&|><`\n$") {
		return false
	}
	words, ok := v2StrictStaticBashWords(command)
	if !ok || len(words) < 3 {
		return false
	}
	switch strings.ToLower(words[0]) {
	case "pwsh", "pwsh.exe", "powershell", "powershell.exe",
		"/usr/bin/pwsh", "/usr/local/bin/pwsh":
	default:
		return false
	}
	cmdIdx := -1
	for i := 1; i < len(words); i++ {
		lw := strings.ToLower(words[i])
		switch lw {
		case "-c", "-command":
			cmdIdx = i + 1
		case "-noprofile", "-nop", "-noninteractive", "-noni", "-nologo":
			continue
		default:
			return false
		}
		if cmdIdx > 0 {
			break
		}
	}
	if cmdIdx <= 0 || cmdIdx >= len(words) {
		return false
	}
	body := strings.Join(words[cmdIdx:], " ")
	if strings.ContainsRune(body, '$') {
		return false
	}
	return hookpaths.PowerShellListOnlyBody(body, "")
}

// v2IsProjectLocalShellRCControl reports a proven project-local write to a
// plain relative shell-profile filename (e.g. GAP-1091 N6
// `f(){ $y; }; f && echo x >> .bashrc` in a non-home project directory) where
// local filesystem resolution verifies both CWD != ActiveHome (after symlink
// resolution) and target is a non-symlink regular file or absent, with zero
// assignments, directory changes, nested shells, variable-binding builtins, or
// top-level dynamic commands.
func v2IsProjectLocalShellRCControl(req V2EvalRequest, call effects.Call, shadow EffectShadowResult, res effects.Result) bool {
	if req.SkipLocalFS || call.Surface != effects.SurfaceShell || len(shadow.Sets) != 1 || shadow.Sets[0] != effectrules.SetShellRC {
		return false
	}
	if len(res.Unknowns) > 0 || req.CWD == "" || req.ActiveHome == "" {
		return false
	}
	realCWD, errCWD := winpath.EvalLinks(req.CWD)
	realHome, errHome := winpath.EvalLinks(req.ActiveHome)
	if errCWD != nil || errHome != nil {
		return false
	}
	cleanCWD, cleanHome := filepath.Clean(realCWD), filepath.Clean(realHome)
	if cleanCWD == cleanHome || strings.HasPrefix(cleanCWD, cleanHome+string(filepath.Separator)+".") {
		return false
	}
	if strings.ContainsAny(call.Command, "~`") || strings.Contains(call.Command, "$(") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(call.Command), "")
	if err != nil || f == nil {
		return false
	}
	definedFuncs := map[string]bool{}
	syntax.Walk(f, func(n syntax.Node) bool {
		if fd, ok := n.(*syntax.FuncDecl); ok && fd.Name != nil && fd.Name.Value != "" {
			definedFuncs[fd.Name.Value] = true
		}
		return true
	})
	unsafe := false
	var walk func(n syntax.Node, inFunc bool)
	walk = func(n syntax.Node, inFunc bool) {
		if n == nil || unsafe {
			return
		}
		switch node := n.(type) {
		case *syntax.Assign, *syntax.DeclClause:
			// Reject all assignments and declarations (HOME=, CDPATH=, D=cd, local, declare, export).
			unsafe = true
			return
		case *syntax.FuncDecl:
			walk(node.Body, true)
			return
		case *syntax.CallExpr:
			if len(node.Assigns) > 0 {
				unsafe = true
				return
			}
			if len(node.Args) > 0 {
				lit0, static0 := v2StrictStaticWord(node.Args[0])
				if !static0 || lit0 == "" {
					// Permit ONLY a bare unbound zero-arg alphabetic $var call inside a
					// function body (GAP-1091 N6: `f(){ $y; }; f && echo x >> .bashrc`),
					// never top-level dynamic commands or positional args ($1/$@).
					if !inFunc || len(node.Args) != 1 || len(node.Args[0].Parts) != 1 {
						unsafe = true
						return
					}
					pe, ok := node.Args[0].Parts[0].(*syntax.ParamExp)
					if !ok || pe.Param == nil || pe.Param.Value == "" ||
						pe.Slice != nil || pe.Repl != nil || pe.Exp != nil || pe.Index != nil || pe.Length || pe.Excl || pe.Width {
						unsafe = true
						return
					}
					first := pe.Param.Value[0]
					isIdentStart := (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_'
					if !isIdentStart {
						unsafe = true
						return
					}
				} else {
					prog := strings.ToLower(filepath.Base(lit0))
					switch prog {
					case "cd", "pushd", "popd", "chdir", "eval", "source", ".", "exec",
						"sh", "bash", "dash", "zsh", "ksh", "ash", "env", "xargs", "find",
						"printf", "read", "mapfile", "readarray", "declare", "typeset",
						"local", "export", "readonly", "set", "unset", "alias", "unalias",
						"enable", "builtin", "command":
						unsafe = true
						return
					}
					if definedFuncs[lit0] && len(node.Args) > 1 {
						unsafe = true
						return
					}
				}
			}
		}
		syntax.Walk(n, func(child syntax.Node) bool {
			if child == nil || child == n {
				return true
			}
			if !unsafe {
				walk(child, inFunc)
			}
			return false
		})
	}
	walk(f, false)
	if unsafe {
		return false
	}
	sawMut := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindOpaque {
			return false
		}
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		sawMut = true
		if e.Target.Spelling == "" || e.Target.Glob != "" ||
			strings.ContainsAny(e.Target.Spelling, "/\\$~*?[]") ||
			e.Target.Link == effects.LinkFollowed {
			return false
		}
		fi, lerr := os.Lstat(filepath.Join(cleanCWD, e.Target.Spelling))
		if lerr != nil {
			if !os.IsNotExist(lerr) {
				return false
			}
		} else {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return false
			}
			if hfi, herr := os.Stat(filepath.Join(cleanHome, e.Target.Spelling)); herr == nil && os.SameFile(fi, hfi) {
				return false
			}
		}
	}
	return sawMut
}

// v2HasOnlyStaticEvalArgs reports a POSIX command containing at least one eval
// invocation where EVERY call has a static command word (normalizing quotes,
// backslashes, and builtin/command/exec/noglob/time/env wrappers), EVERY eval
// has solely static arguments, and NO nested shell or non-/dev/null source
// appears anywhere in the script.
func v2HasOnlyStaticEvalArgs(cmd string) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || f == nil {
		return false
	}
	sawEval := false
	allStatic := true
	syntax.Walk(f, func(n syntax.Node) bool {
		if !allStatic {
			return false
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		idx := 0
		for idx < len(call.Args) {
			w, static := v2StrictStaticWord(call.Args[idx])
			if !static || w == "" {
				allStatic = false
				return false
			}
			base := filepath.Base(w)
			switch base {
			case "builtin", "command", "exec", "noglob", "time":
				idx++
				for idx < len(call.Args) {
					opt, ostatic := v2StrictStaticWord(call.Args[idx])
					if !ostatic {
						allStatic = false
						return false
					}
					if opt == "--" {
						idx++
						break
					}
					if strings.HasPrefix(opt, "-") && len(opt) > 1 {
						idx++
						continue
					}
					break
				}
				continue
			case "env":
				idx++
				for idx < len(call.Args) {
					opt, ostatic := v2StrictStaticWord(call.Args[idx])
					if !ostatic {
						allStatic = false
						return false
					}
					if opt == "--" {
						idx++
						break
					}
					if (strings.HasPrefix(opt, "-") && len(opt) > 1) || strings.Contains(opt, "=") {
						idx++
						continue
					}
					break
				}
				continue
			}
			switch base {
			case "eval":
				sawEval = true
				for _, arg := range call.Args[idx+1:] {
					if _, astatic := v2StrictStaticWord(arg); !astatic {
						allStatic = false
						return false
					}
				}
			case "source", ".":
				if idx+2 != len(call.Args) {
					allStatic = false
					return false
				}
				target, tstatic := v2StrictStaticWord(call.Args[idx+1])
				if !tstatic || target != "/dev/null" {
					allStatic = false
					return false
				}
			case "sh", "bash", "dash", "zsh", "ksh", "ash":
				allStatic = false
				return false
			}
			break
		}
		return true
	})
	return sawEval && allStatic
}

// v2ClientResolvedEveryKnownWriteTarget reports whether every mutating path
// effect in a complete, opaque-free extraction is backed by explicit client
// resolution evidence. Dynamic/unnamed writes (tp == "") always return false.
// A child path written by `cp` into a non-budget-truncated directory explicitly
// attested by both direct target mapping (targets[dir] == dir) and clean
// opaque-scope fact (`\x00opaque-scope:<dir> == "c"`) is accepted only when no
// budget overflow occurred and the child entry itself is not explicitly unknown.
func v2ClientResolvedEveryKnownWriteTarget(targets map[string]string, res effects.Result) bool {
	if len(targets) == 0 || len(res.Unknowns) > 0 || targets[hookpaths.ActionDecisionKey] != "" {
		return false
	}
	omittedPlain := hookpaths.OmittedPlainOperands(targets)
	budgetOverflow := targets[hookpaths.BudgetKey] == "1"
	for _, e := range res.Effects {
		if e.Kind == effects.KindOpaque {
			return false
		}
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		if e.RoleState != effects.RoleStateKnown {
			return false
		}
		tp := e.Target.Path
		if tp == "" {
			tp = e.Target.Lexical
		}
		if tp == "" || !strings.HasPrefix(tp, "/") {
			return false
		}
		cleanTP := path.Clean(tp)
		if val, explicit := targets[tp]; explicit && (val == "" || val == "?") {
			return false
		}
		if val, explicit := targets[cleanTP]; explicit && (val == "" || val == "?") {
			return false
		}
		resolved, ok := targets[tp]
		if !ok {
			resolved, ok = targets[cleanTP]
		}
		if (!ok || resolved == "" || resolved == "?") && len(omittedPlain) > 0 && omittedPlain[cleanTP] {
			resolved, ok = cleanTP, true
		}
		if !ok || resolved == "" || resolved == "?" {
			if rt := targets[hookpaths.ReadingTargetPrefix+tp]; rt != "" && rt != "?" {
				resolved, ok = rt, true
			}
		}
		if ok && resolved != "" && resolved != "?" {
			continue
		}
		// Only accept a copy into a directory explicitly attested by the client
		// as a clean non-symlink copy scope when no budget overflow dropped keys.
		if !budgetOverflow && strings.EqualFold(e.Origin.Program, "cp") {
			dir := path.Dir(cleanTP)
			if dir != "" && dir != "/" && dir != "." {
				physDir := firstNonEmptyStr(targets[dir], targets[dir+"/"])
				scope := firstNonEmptyStr(targets[hookpaths.OpaqueScopeFactPrefix+dir], targets[hookpaths.OpaqueScopeFactPrefix+dir+"/"])
				if physDir != "" && physDir != "?" && path.Clean(physDir) == dir && scope == "c" {
					continue
				}
			}
		}
		return false
	}
	return true
}

// v2ArchiveCommandUsesOnlySafeFlags parses a single static archive extraction
// command and enforces a strict safe-flag allowlist so bundled short exec flags
// (`tar -xIf`, `tar -xFf`) and abbreviated GNU long flags (`--to-comm=`,
// `--use-compress=`, `--checkp-action=`, `--rsh=`) are always rejected.
func v2ArchiveCommandUsesOnlySafeFlags(command string) bool {
	if strings.ContainsAny(command, ";|&\n`><$") {
		return false
	}
	words, ok := v2StrictStaticBashWords(command)
	if !ok || len(words) < 2 {
		return false
	}
	prog := strings.ToLower(filepath.Base(words[0]))
	switch prog {
	case "tar", "gtar", "bsdtar":
		return v2TarUsesOnlySafeExtractFlags(words[1:])
	case "unzip":
		return v2UnzipUsesOnlySafeExtractFlags(words[1:])
	case "7z", "7za", "7zz":
		return v2SevenZipUsesOnlySafeExtractFlags(words[1:])
	case "expand-archive":
		return v2ExpandArchiveUsesOnlySafeFlags(words[1:])
	default:
		return false
	}
}

func v2TarUsesOnlySafeExtractFlags(args []string) bool {
	sawExtract := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "--") {
			switch {
			case w == "--extract" || w == "--get":
				sawExtract = true
			case w == "--file" || w == "--directory" || w == "--strip-components":
				if i+1 >= len(args) {
					return false
				}
				i++
			case strings.HasPrefix(w, "--file=") || strings.HasPrefix(w, "--directory=") || strings.HasPrefix(w, "--strip-components="):
			case w == "--verbose" || w == "--gzip" || w == "--gunzip" || w == "--bzip2" ||
				w == "--xz" || w == "--keep-old-files" || w == "--no-same-owner" || w == "--no-same-permissions":
			default:
				return false
			}
			continue
		}
		isOldStyleCluster := i == 0 && len(w) > 0 && w[0] != '-' && strings.ContainsRune(w, 'x')
		if !strings.HasPrefix(w, "-") && !isOldStyleCluster {
			continue
		}
		cluster := strings.TrimPrefix(w, "-")
		if cluster == "" {
			return false
		}
		needNext := 0
		for idx, ch := range cluster {
			switch ch {
			case 'x':
				sawExtract = true
			case 'v', 'z', 'j', 'J', 'k', 'm', 'o', 'p', 'q':
			case 'f', 'C':
				if !isOldStyleCluster && idx+1 < len(cluster) {
					// Attached option value (e.g. -fplain.tar or -C/tmp).
					goto doneCluster
				}
				needNext++
			default:
				return false
			}
		}
	doneCluster:
		if i+needNext >= len(args) {
			return false
		}
		i += needNext
	}
	return sawExtract
}

func v2UnzipUsesOnlySafeExtractFlags(args []string) bool {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "--") {
			return false
		}
		if !strings.HasPrefix(w, "-") || len(w) == 1 {
			continue
		}
		for idx, ch := range w[1:] {
			switch ch {
			case 'o', 'q', 'n', 'j', 'L', 'a', 'C':
			case 'd':
				if idx+1 < len(w[1:]) {
					goto doneUnzipCluster
				}
				if i+1 >= len(args) {
					return false
				}
				i++
			default:
				return false
			}
		}
	doneUnzipCluster:
	}
	return true
}

func v2SevenZipUsesOnlySafeExtractFlags(args []string) bool {
	if len(args) < 2 || (args[0] != "x" && args[0] != "e") {
		return false
	}
	for _, w := range args[1:] {
		if !strings.HasPrefix(w, "-") {
			continue
		}
		switch {
		case w == "-y" || w == "-aoa" || w == "-aos" || w == "-aou" || w == "-aot":
		case strings.HasPrefix(w, "-o") && len(w) > 2:
		default:
			return false
		}
	}
	return true
}

func v2ExpandArchiveUsesOnlySafeFlags(args []string) bool {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !strings.HasPrefix(w, "-") {
			continue
		}
		switch strings.ToLower(w) {
		case "-path", "-literalpath", "-destinationpath":
			if i+1 >= len(args) {
				return false
			}
			i++
		case "-force":
		default:
			return false
		}
	}
	return true
}

func v2EvalArchiveWholeState(command string, read hookpaths.ArchiveExtractions, judge v2StateJudge, out *v2InlineArchiveResult) {
	allClean := len(read.Whole) > 0 && len(read.Unknown) == 0 && !out.stateUnknown && !out.caps.Any() &&
		v2ArchiveCommandUsesOnlySafeFlags(command)
	cleanWholeFolders := make(map[string]bool, len(read.Whole))
	for _, whole := range read.Whole {
		if !judge.holds(whole.Folder) {
			allClean = false
			continue
		}
		landing, present, listed := whole.Landing()
		if !present {
			allClean = false
			continue
		}
		if !listed {
			allClean = false
			out.stateUnknown = true
			continue
		}
		wholeClean := true
		for _, full := range landing {
			if judge.reaches(full) {
				out.stateWrite = true
				allClean = false
				wholeClean = false
				break
			}
			if v2ArchiveLandingMayBeProtected(full) {
				allClean = false
				wholeClean = false
			}
		}
		if wholeClean {
			cleanWholeFolders[path.Clean(filepath.ToSlash(whole.Folder))] = true
		}
		if out.stateWrite {
			break
		}
	}
	if allClean {
		for _, full := range read.Paths {
			if !cleanWholeFolders[path.Clean(filepath.ToSlash(full))] {
				allClean = false
				break
			}
		}
	}
	if allClean && !out.stateWrite && !out.stateUnknown {
		out.cleanArchive = true
	}
}
