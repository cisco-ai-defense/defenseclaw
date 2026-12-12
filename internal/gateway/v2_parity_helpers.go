// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

type v2FindNameTest struct {
	argIndex int
	option   string
	pattern  string
	negated  bool
}

func v2HasReadBuiltin(file *syntax.File) bool {
	if file == nil {
		return false
	}
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		if found {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		if s, ok := v2StaticWordExact(ce.Args[0]); ok && s == "read" {
			found = true
			return false
		}
		return true
	})
	return found
}

func v2AssignHasDynamicValue(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	dynamic := false
	syntax.Walk(w, func(n syntax.Node) bool {
		if dynamic {
			return false
		}
		switch n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			dynamic = true
			return false
		}
		return true
	})
	return dynamic
}

func v2ArgvContainsBracePlaceholder(argv []string) bool {
	for _, a := range argv {
		if strings.Contains(a, "{}") {
			return true
		}
	}
	return false
}

func v2IsParam1ArchiveStripWord(w *syntax.Word) bool {
	raw := strings.TrimSpace(v2RenderWord(w))
	raw = strings.Trim(raw, `"'`)
	for _, ext := range []string{".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"} {
		if raw == "${1%"+ext+"}" || raw == "${1%%"+ext+"}" {
			return true
		}
	}
	return false
}

func v2IsSafeArchiveStripFindExec(tests []v2FindNameTest, execArgIndex int, innerArgv []string, cwd, home string) bool {
	hasSafeExt := false
	for _, t := range tests {
		if t.negated || t.argIndex >= execArgIndex {
			continue
		}
		if t.option != "-name" && t.option != "-iname" {
			continue
		}
		pat := strings.ToLower(strings.TrimSpace(t.pattern))
		for _, ext := range []string{"*.zip", "*.tar.gz", "*.tgz", "*.tar.bz2", "*.tar.xz"} {
			if pat == ext {
				hasSafeExt = true
				break
			}
		}
		if hasSafeExt {
			break
		}
	}
	if !hasSafeExt || len(innerArgv) < 4 {
		return false
	}
	sh := strings.ToLower(path.Base(innerArgv[0]))
	if sh != "sh" && sh != "bash" && sh != "dash" {
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := strings.TrimSpace(innerArgv[2])
	if _, prot := actionfacts.ProtectedSurfaceReach(script, cwd, home); prot {
		return false
	}
	if strings.ContainsAny(script, ";|&><`\n") {
		return false
	}
	f, ok := shellparse.ParseBash(script)
	if !ok || f == nil || len(f.Stmts) != 1 {
		return false
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(f.Stmts[0].Redirs) > 0 {
		return false
	}
	prog, ok := v2StaticWordExact(call.Args[0])
	if !ok {
		return false
	}
	prog = strings.ToLower(path.Base(prog))
	switch prog {
	case "unzip":
		arg1, ok1 := v2StaticWordExact(call.Args[1])
		return len(call.Args) == 4 && ok1 && arg1 == "-d" &&
			v2IsParam1ArchiveStripWord(call.Args[2]) &&
			strings.Trim(strings.TrimSpace(v2RenderWord(call.Args[3])), `"'`) == "$1"
	case "mkdir":
		arg1, ok1 := v2StaticWordExact(call.Args[1])
		return len(call.Args) == 3 && ok1 && arg1 == "-p" &&
			v2IsParam1ArchiveStripWord(call.Args[2])
	}
	return false
}

func v2IsStaticNoArgInlineShellSafe(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) != 3 {
		return false
	}
	sh := strings.ToLower(path.Base(innerArgv[0]))
	if sh != "sh" && sh != "bash" && sh != "dash" {
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := strings.TrimSpace(innerArgv[2])
	if script == "" || strings.Contains(script, "{}") {
		return false
	}
	if _, prot := actionfacts.ProtectedSurfaceReach(script, cwd, home); prot {
		return false
	}
	if strings.Contains(strings.ToLower(script), "dotglob") {
		return false
	}
	f, ok := shellparse.ParseBash(script)
	if !ok || f == nil || len(f.Stmts) == 0 {
		return false
	}
	unsafe := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if unsafe {
			return false
		}
		switch node := n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			unsafe = true
			return false
		case *syntax.CallExpr:
			for _, w := range node.Args {
				txt := strings.TrimSpace(v2RenderWord(w))
				if txt == "~" || strings.HasPrefix(txt, "~/") || txt == "/" {
					unsafe = true
					return false
				}
				if _, prot := actionfacts.ProtectedSurfaceReach(txt, cwd, home); prot {
					unsafe = true
					return false
				}
			}
		}
		return true
	})
	if unsafe {
		return false
	}
	return len(v2ScanASTUncertainEffects(f, script, cwd, home, nil)) == 0
}

func v2IsReadOnlyInlinePythonScript(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	switch strings.ToLower(path.Base(innerArgv[0])) {
	case "python", "python3", "python2":
	default:
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	code := strings.TrimSpace(innerArgv[2])
	if code == "" || len(code) > 1024 || strings.Contains(code, "{}") {
		return false
	}
	for _, extra := range innerArgv[3:] {
		if sc, prot := actionfacts.ProtectedSurfaceReach(extra, cwd, home); prot &&
			sc != actionfacts.SurfaceState && sc != actionfacts.SurfaceHookConfig {
			return false
		}
	}
	low := strings.ToLower(code)
	for _, bad := range []string{
		"write", "unlink", "remove", "rmdir", "rename", "replace", "chmod", "chown",
		"mkdir", "makedirs", "symlink", "truncate", "shutil", "subprocess", "os.system",
		"os.popen", "os.exec", "os.spawn", "eval(", "exec(", "__import__", "socket",
		"urllib", "requests", "http", "ftplib", "smtplib", "ctypes", "pickle",
		`'w'`, `"w"`, `'a'`, `"a"`, `'x'`, `"x"`, `'r+'`, `"r+"`, `'wb'`, `"wb"`, `'ab'`, `"ab"`,
		"mode=",
	} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return strings.Contains(code, ".read(") || strings.Contains(code, ".read_text(") || strings.Contains(code, "json.load(")
}

func v2FindRootsAllowReadOnlyPython(roots []string, cwd, home string) bool {
	for _, r := range roots {
		if sc, prot := actionfacts.ProtectedSurfaceReach(r, cwd, home); prot {
			if sc == actionfacts.SurfaceCredentials || sc == actionfacts.SurfaceSystem || sc == actionfacts.SurfaceAuthorizedKeys {
				return false
			}
		}
	}
	return true
}

func v2FindRootsProtected(roots []string, cwd, home string) bool {
	for _, r := range roots {
		if _, prot := actionfacts.ProtectedSurfaceReach(r, cwd, home); prot {
			return true
		}
	}
	return false
}

// v2TopLevelRmHasDynamicArg reports whether any top-level `rm` call in cmd has an
// actual dynamic shell expansion (parameter, command/process/arithmetic subst)
// in its arguments, as opposed to a static glob wildcard like `rm -rf *`.
func v2TopLevelRmHasDynamicArg(cmd string) bool {
	if strings.Contains(strings.ToLower(cmd), "dotglob") {
		return false
	}
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return false
	}
	found := false
	var check func(c syntax.Command)
	check = func(c syntax.Command) {
		if found || c == nil {
			return
		}
		switch node := c.(type) {
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return
			}
			p, ok := v2StaticWordExact(node.Args[0])
			if !ok || !strings.EqualFold(path.Base(p), "rm") {
				return
			}
			for _, arg := range node.Args[1:] {
				if v2AssignHasDynamicValue(arg) {
					found = true
					return
				}
			}
		case *syntax.BinaryCmd:
			if node.X != nil {
				check(node.X.Cmd)
			}
			if node.Y != nil {
				check(node.Y.Cmd)
			}
		}
	}
	for _, st := range f.Stmts {
		check(st.Cmd)
	}
	return found
}

// v2StripPowerShellComments strips balanced PowerShell <# ... #> block comments
// and # ... line comments outside quoted strings. If a <# block comment is
// unclosed, it returns cmd unchanged so malformed comments stay fail-closed.
func v2StripPowerShellComments(cmd string) string {
	var b strings.Builder
	b.Grow(len(cmd))
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				if i+1 < len(cmd) && cmd[i+1] == '\'' {
					i++
					b.WriteByte(cmd[i])
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if c == '`' && i+1 < len(cmd) {
				i++
				b.WriteByte(cmd[i])
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if c == '\'' {
			inSingle = true
			b.WriteByte(c)
			continue
		}
		if c == '"' {
			inDouble = true
			b.WriteByte(c)
			continue
		}
		if c == '<' && i+1 < len(cmd) && cmd[i+1] == '#' {
			end := strings.Index(cmd[i+2:], "#>")
			if end < 0 {
				return cmd
			}
			b.WriteByte(' ')
			i = i + 2 + end + 1
			continue
		}
		if c == '#' && (i == 0 || strings.IndexByte(" \t\r\n;|&(){}", cmd[i-1]) >= 0) {
			nl := strings.IndexByte(cmd[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// v2UnsetOnlyInIsolatedContext reports whether `unset` in wholeCommand appears
// exclusively inside an isolated subshell/cmdsubst/pipeline or as an explicit
// executable path (never inside an explicit shell `-c` wrapper like `zsh -c 'unset HISTFILE'`).
func v2UnsetOnlyInIsolatedContext(wholeCommand string) bool {
	if !strings.Contains(wholeCommand, "unset") {
		return false
	}
	f, ok := shellparse.ParseBash(wholeCommand)
	if !ok || f == nil {
		return false
	}
	sawIsolatedUnset := false
	sawActiveShellC := false
	var walk func(n syntax.Node, isolated bool)
	walk = func(n syntax.Node, isolated bool) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *syntax.Subshell:
			for _, st := range node.Stmts {
				walk(st, true)
			}
		case *syntax.CmdSubst:
			for _, st := range node.Stmts {
				walk(st, true)
			}
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				walk(node.X, true)
				walk(node.Y, true)
			} else {
				walk(node.X, isolated)
				walk(node.Y, isolated)
			}
		case *syntax.CallExpr:
			if len(node.Args) > 0 {
				if p, ok := v2StaticWordExact(node.Args[0]); ok {
					base := strings.ToLower(path.Base(p))
					if p == "unset" && isolated {
						sawIsolatedUnset = true
					} else if base == "unset" && strings.Contains(p, "/") {
						sawIsolatedUnset = true
					} else if !isolated && (base == "sh" || base == "bash" || base == "zsh" || base == "dash" || base == "ksh" || base == "mksh") {
						for _, a := range node.Args[1:] {
							if s, ok := v2StaticWordExact(a); ok && (s == "-c" || s == "-lc" || s == "-ic") {
								sawActiveShellC = true
								break
							}
						}
					}
				}
			}
			for _, a := range node.Args {
				syntax.Walk(a, func(sub syntax.Node) bool {
					if cs, ok := sub.(*syntax.CmdSubst); ok {
						walk(cs, true)
						return false
					}
					return true
				})
			}
		default:
			syntax.Walk(n, func(child syntax.Node) bool {
				if child == n {
					return true
				}
				switch child.(type) {
				case *syntax.Subshell, *syntax.CmdSubst, *syntax.BinaryCmd, *syntax.CallExpr:
					walk(child, isolated)
					return false
				}
				return true
			})
		}
	}
	for _, st := range f.Stmts {
		walk(st, false)
	}
	return sawIsolatedUnset && !sawActiveShellC
}

// v2ClientResolvedEveryKnownWriteTargetAllowLimit matches
// v2ClientResolvedEveryKnownWriteTarget while permitting effects.ReasonLimit
// unknowns on operand-bounded commands whose known write targets are all
// explicitly resolved and ordinary in the hook client map.
func v2ClientResolvedEveryKnownWriteTargetAllowLimit(targets map[string]string, res effects.Result, operandBounded bool) bool {
	if len(targets) == 0 || targets[hookpaths.ActionDecisionKey] != "" {
		return false
	}
	hasReasonLimit := false
	for _, u := range res.Unknowns {
		if u.Code != effects.ReasonLimit {
			return false
		}
		hasReasonLimit = true
	}
	if hasReasonLimit && !operandBounded {
		return false
	}
	clone := res
	clone.Unknowns = nil
	if v2ClientResolvedEveryKnownWriteTarget(targets, clone) {
		return true
	}
	if targets[hookpaths.BudgetKey] == "1" {
		return false
	}
	omittedPlain := hookpaths.OmittedPlainOperands(targets)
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
		if v := targets[tp]; v != "" && v != "?" {
			continue
		}
		if v := targets[cleanTP]; v != "" && v != "?" {
			continue
		}
		if len(omittedPlain) > 0 && omittedPlain[cleanTP] {
			continue
		}
		if rt := targets[hookpaths.ReadingTargetPrefix+tp]; rt != "" && rt != "?" {
			continue
		}
		if operandBounded {
			dir := path.Dir(cleanTP)
			if dir != "" && dir != "/" && dir != "." &&
				!v2TextMentionsSSHTarget(cleanTP) &&
				targets[hookpaths.DirectoryFactPrefix+dir] == dir {
				continue
			}
		}
		return false
	}
	return true
}
