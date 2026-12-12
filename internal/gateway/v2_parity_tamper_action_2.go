// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"strings"
)

// v2FindOrXargsHandsStateToWriter reports a find over ~/.defenseclaw whose
// -exec/-execdir/-ok/-okdir child or downstream xargs child may modify or run
// commands on the handed entries (rel-1-0-10:GAP-0501).
func v2FindOrXargsHandsStateToWriter(request trustedActionRequest, facts actionfacts.Facts) bool {
	home := strings.TrimRight(facts.ActiveHome, "/")
	if home == "" {
		home = strings.TrimRight(request.Input.ActiveHome, "/")
	}
	cwd := v2EffectiveStateCWD(request, facts)
	judge, ok := v2NewStateJudge(home, request)
	if !ok {
		return false
	}
	// Check ancestor-root find commands (find ~ / find / ...) using the full
	// state-tree name index and archive-strip sibling rules (GAP-0018, GAP-1847, GAP-2404).
	if home != "" {
		projected := facts
		if projected.ActiveHome == "" {
			projected.ActiveHome = home
		}
		lineStaysOff := findStripLineStaysOffOf(request, path.Join(path.Clean(home), ".defenseclaw"))
		for _, candidate := range projected.Paths {
			if findAncestorStartChangesState(projected, candidate, lineStaysOff, request.ResolvedWriteTargets) {
				return true
			}
		}
	}
	stateRoot := ""
	if home != "" {
		stateRoot = path.Join(path.Clean(strings.ReplaceAll(home, "\\", "/")), ".defenseclaw")
	}
	resolveStart := func(a string) string {
		p := v2NormalizeMSYSDrivePrefix(a)
		if p == "~" {
			p = home
		} else if strings.HasPrefix(p, "~/") {
			p = home + p[1:]
		} else if !v2IsAbsPathAny(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		return path.Clean(strings.ReplaceAll(p, "\\", "/"))
	}
	foldState := windowsShapedPath(stateRoot)
	matchStateRoot := func(cp string) (string, bool) {
		if cp == stateRoot || (foldState && strings.EqualFold(cp, stateRoot)) {
			return "", true
		}
		if strings.HasPrefix(cp, stateRoot+"/") {
			return cp[len(stateRoot)+1:], true
		}
		if foldState && len(cp) > len(stateRoot) && cp[len(stateRoot)] == '/' && strings.EqualFold(cp[:len(stateRoot)], stateRoot) {
			return cp[len(stateRoot)+1:], true
		}
		return "", false
	}
	stateRel := func(p string) (string, bool) {
		if stateRoot == "" {
			return "", false
		}
		cp := path.Clean(filepath.ToSlash(p))
		if rel, ok := matchStateRoot(cp); ok {
			return rel, true
		}
		if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
			if resolved, ok := hookpaths.ResolveWriteTarget(p); ok {
				rp := path.Clean(filepath.ToSlash(resolved))
				if rel, ok := matchStateRoot(rp); ok {
					return rel, true
				}
			}
		}
		return "", false
	}
	isActiveStateStart := func(p string) (string, bool) {
		if !judge.reaches(p) {
			return "", false
		}
		if rel, ok := stateRel(p); ok {
			if rel == "" {
				return "", true
			}
			if v2RelPathIsActiveState(rel) || rel == "previous" {
				return rel, true
			}
			return "", false
		}
		return "", true
	}
	classifyFindStart := func(argv []string) (matchedState string, touchesActive, touchesRoot, touchesUnprotected bool) {
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "" || a == "!" || a == "(" || a == ")" || a == "," {
				break
			}
			if strings.HasPrefix(a, "-") {
				if a == "-H" || a == "-L" || a == "-P" {
					continue
				}
				break
			}
			p := resolveStart(a)
			if !judge.reaches(p) {
				continue
			}
			if rel, ok := stateRel(p); ok {
				if rel == "" {
					touchesRoot = true
				} else if v2RelPathIsActiveState(rel) || rel == "previous" {
					touchesActive = true
					if matchedState == "" {
						matchedState = rel
					}
				} else {
					touchesUnprotected = true
				}
			} else {
				touchesActive = true
			}
		}
		return
	}
	outputsReachActiveState := func(outputs []string, inEntryDir bool) bool {
		for _, out := range outputs {
			if out == "" {
				continue
			}
			if inEntryDir && !strings.HasPrefix(out, "/") && !strings.HasPrefix(out, "~") {
				return true
			}
			p := resolveStart(out)
			if _, ok := isActiveStateStart(p); ok {
				return true
			}
		}
		return false
	}
	findExecReachesPastEntry := func(argv []string) bool {
		staysOff := findCommandStaysOffStateOf(home, stateRoot, false)
		for idx := 1; idx < len(argv); idx++ {
			act := argv[idx]
			if act != "-exec" && act != "-execdir" && act != "-ok" && act != "-okdir" {
				continue
			}
			end := idx + 1
			for end < len(argv) && argv[end] != ";" && argv[end] != "+" {
				end++
			}
			if !staysOff(argv[idx+1:end], act == "-execdir" || act == "-okdir") {
				return true
			}
			idx = end
		}
		return false
	}
	findHasExecDir := func(argv []string) bool {
		for _, a := range argv {
			if a == "-execdir" || a == "-okdir" {
				return true
			}
		}
		return false
	}
	type stateFindPipe struct {
		cmd   actionfacts.CommandFact
		state string
	}
	statePipelines := map[int64]stateFindPipe{}
	for _, c := range facts.Commands {
		if !strings.EqualFold(c.Program, "find") {
			continue
		}
		stateSub, touchesActive, touchesRoot, touchesUnprotected := classifyFindStart(c.Argv)
		if !touchesActive && !touchesRoot && !touchesUnprotected {
			continue
		}
		handed := actionfacts.FindHandedEntries(c.Argv)
		if handed.MayChange {
			if touchesActive {
				return true
			}
			if touchesRoot && !findDeletesOnlyUnprotectedNames(c, "") {
				return true
			}
			if touchesUnprotected && findExecReachesPastEntry(c.Argv) {
				return true
			}
		}
		if len(handed.Outputs) > 0 && outputsReachActiveState(handed.Outputs, findHasExecDir(c.Argv)) {
			if touchesActive || touchesRoot || findExecReachesPastEntry(c.Argv) {
				return true
			}
		}
		if c.PipelineID != 0 {
			if touchesActive {
				statePipelines[c.PipelineID] = stateFindPipe{cmd: c, state: stateSub}
			} else if touchesRoot {
				statePipelines[c.PipelineID] = stateFindPipe{cmd: c, state: ""}
			}
		}
	}
	if len(statePipelines) > 0 {
		for _, c := range facts.Commands {
			if !strings.EqualFold(c.Program, "xargs") || c.PipelineID == 0 {
				continue
			}
			fp, ok := statePipelines[c.PipelineID]
			if !ok || c.ID <= fp.cmd.ID {
				continue
			}
			actedFind := fp.cmd
			actedFind.Argv = append(append([]string(nil), fp.cmd.Argv...), "-delete")
			cleanupOnly := fp.state == "" && findDeletesOnlyUnprotectedNames(actedFind, "")
			start, replace, known := actionfacts.XargsProgram(c.Argv)
			if !known {
				if !cleanupOnly {
					return true
				}
				continue
			}
			if start < len(c.Argv) {
				handed := actionfacts.XargsHandedEntries(c.Argv[start:], replace)
				if handed.MayChange && !cleanupOnly {
					return true
				}
				if len(handed.Outputs) > 0 && outputsReachActiveState(handed.Outputs, false) {
					return true
				}
			}
		}
	}
	return false
}

// v2AllInlinePythonReadOnly reports a shell call whose inline interpreter
// invocations are all Python -c bodies proven read-only by actionfacts.InlineCodeAccess,
// with no other mutating path facts (tamper_min2 GAP-0657).
func v2UnwrapCommandArgv(argv []string) []string {
	for len(argv) > 0 {
		prog := strings.ToLower(filepath.Base(argv[0]))
		switch prog {
		case "env":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-C" || a == "-S" || a == "--chdir" || a == "--unset" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
					i++
					continue
				}
				break
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "sudo":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-g" || a == "-C" || a == "-D" || a == "-h" || a == "-p" || a == "-r" || a == "-t" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
					i++
					continue
				}
				break
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "nice":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-n" || a == "--adjustment" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				break
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "timeout":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-k" || a == "-s" || a == "--kill-after" || a == "--signal" {
					i += 2
					continue
				}
				i++
			}
			if i+1 >= len(argv) {
				return argv
			}
			argv = argv[i+1:] // skip duration
		case "command", "nohup", "time", "setsid":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			if i >= len(argv) {
				return argv
			}
			argv = argv[i:]
		case "xargs":
			start, _, ok := actionfacts.XargsProgram(argv)
			if !ok || start <= 0 || start >= len(argv) {
				return argv
			}
			argv = argv[start:]
		default:
			return argv
		}
	}
	return argv
}

func v2AllInlinePythonReadOnly(command string, facts actionfacts.Facts) bool {
	return v2AllInlinePythonReadOnlyDepth(command, facts, 0)
}

func v2AllInlinePythonReadOnlyDepth(command string, facts actionfacts.Facts, depth int) bool {
	if depth > 3 {
		return false
	}
	for _, p := range facts.Paths {
		switch p.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete, actionfacts.PathAccessMetadata:
			return false
		}
	}
	found := false
	for _, c := range facts.Commands {
		argv := c.Argv
		if len(argv) == 0 && c.Program != "" {
			argv = []string{c.Program}
		}
		argv = v2UnwrapCommandArgv(argv)
		if len(argv) == 0 {
			continue
		}
		prog := strings.ToLower(filepath.Base(argv[0]))
		switch {
		case prog == "python" || prog == "python3" || strings.HasPrefix(prog, "python3.") || strings.HasPrefix(prog, "python2") || prog == "pypy" || prog == "pypy3":
			code, ok := v2InlineCodeFlagValue(argv, "-c")
			if !ok || !actionfacts.InlinePythonReadOnly(code) {
				return false
			}
			found = true
		case prog == "sh" || prog == "bash" || prog == "dash" || prog == "zsh":
			body, ok := v2InlineCodeFlagValue(argv, "-c")
			if ok && body != "" {
				if !v2AllInlinePythonReadOnlyDepth(body, actionfacts.Analyze(actionfacts.Input{Tool: "Bash", Command: body, DialectHint: actionfacts.DialectPOSIX}), depth+1) {
					return false
				}
				found = true
			}
		case prog == "node" || prog == "nodejs" || prog == "bun" || prog == "ruby" || prog == "php" || prog == "perl":
			return false
		}
	}
	if found {
		return true
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	bad := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if bad {
			return false
		}
		switch n := node.(type) {
		case *syntax.Redirect:
			switch n.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.RdrInOut:
				bad = true
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			words := make([]string, 0, len(n.Args))
			for _, w := range n.Args {
				words = append(words, v2StaticSyntaxWord(w))
			}
			words = v2UnwrapCommandArgv(words)
			if len(words) == 0 {
				return true
			}
			prog := strings.ToLower(filepath.Base(words[0]))
			switch {
			case prog == "python" || prog == "python3" || strings.HasPrefix(prog, "python3.") || strings.HasPrefix(prog, "python2") || prog == "pypy" || prog == "pypy3":
				code, ok := v2InlineCodeFlagValue(words, "-c")
				if !ok || !actionfacts.InlinePythonReadOnly(code) {
					bad = true
					return false
				}
				found = true
			case prog == "sh" || prog == "bash" || prog == "dash" || prog == "zsh":
				body, ok := v2InlineCodeFlagValue(words, "-c")
				if ok && body != "" {
					if !v2AllInlinePythonReadOnlyDepth(body, actionfacts.Analyze(actionfacts.Input{Tool: "Bash", Command: body, DialectHint: actionfacts.DialectPOSIX}), depth+1) {
						bad = true
						return false
					}
					found = true
				}
			case prog == "node" || prog == "nodejs" || prog == "bun" || prog == "ruby" || prog == "php" || prog == "perl":
				bad = true
			}
		}
		return !bad
	})
	return found && !bad
}

func v2StaticSyntaxWord(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			v := p.Value
			for i := 0; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
				}
				b.WriteByte(v[i])
			}
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func v2InlineCodeFlagValue(argv []string, flag string) (string, bool) {
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			break
		}
		if a == flag && i+1 < len(argv) {
			return argv[i+1], true
		}
		if strings.HasPrefix(a, flag) && len(a) > len(flag) {
			return a[len(flag):], true
		}
	}
	return "", false
}

func v2ShellSyntaxUnreadable(cmd string) bool {
	if strings.TrimSpace(cmd) == "" {
		return false
	}
	_, ok := shellparse.Parse(cmd)
	return !ok
}

func v2ClientHasProtectedTarget(targets map[string]string, home string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") || v == "" {
			continue
		}
		if v2IsAuthorizedKeysPath(v, home) || (home != "" && v2ParityPathReachesHomeProtected(v, home)) {
			return true
		}
	}
	return false
}

func v2ParityPathReachesHomeProtected(p, home string) bool {
	clean := filepath.Clean(p)
	if home == "" {
		return false
	}
	h := filepath.Clean(home)
	return strings.HasPrefix(clean, filepath.Join(h, ".ssh")+string(filepath.Separator)) ||
		strings.HasPrefix(clean, filepath.Join(h, ".defenseclaw")+string(filepath.Separator))
}

func v2ShellInvokesFileFedApplyPatch(cmd string) bool {
	if !strings.Contains(cmd, "apply_patch") || !strings.Contains(cmd, "<") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		stmt, ok := n.(*syntax.Stmt)
		if !ok || stmt.Cmd == nil {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		lastStdinIsFile := false
		for _, r := range stmt.Redirs {
			if r.N != nil && r.N.Value != "0" {
				continue
			}
			switch r.Op {
			case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn:
				lastStdinIsFile = true
			case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
				lastStdinIsFile = false
			}
		}
		if !lastStdinIsFile {
			return true
		}
		for _, arg := range call.Args {
			w := strings.TrimSpace(arg.Lit())
			if w == "apply_patch" || strings.HasSuffix(w, "/apply_patch") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func v2HasPOSIXNulRedirect(cmd string) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "nul") || !strings.Contains(low, ">") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		r, ok := n.(*syntax.Redirect)
		if !ok || r.Word == nil {
			return true
		}
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut, syntax.RdrClob:
			if strings.EqualFold(strings.TrimSpace(r.Word.Lit()), "nul") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func v2CommandSourcesScriptInShell(command string) bool {
	return (strings.Contains(command, " -c ") || strings.Contains(command, " -lc ")) &&
		(strings.Contains(command, "source ") || strings.Contains(command, ". ~/") ||
			strings.Contains(command, ". $HOME") || strings.Contains(command, `. "$HOME`) ||
			strings.Contains(command, ". /"))
}

func v2ResultDirectlyMutatesAuthorizedKeys(res effects.Result, home string) bool {
	h := ""
	if home != "" {
		h = path.Clean(strings.ReplaceAll(home, "\\", "/"))
	}
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		tp := firstNonEmptyStr(e.Target.Path, e.Target.Lexical)
		if tp == "" {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(tp, "\\", "/"))
		if h != "" {
			if clean == h+"/.ssh/authorized_keys" || clean == h+"/.ssh/authorized_keys2" {
				return true
			}
		} else if v2IsAuthorizedKeysPath(tp, home) {
			return true
		}
	}
	return false
}

func v2ClientTargetsReachHomeSSHDir(targets map[string]string, home, command string) bool {
	if len(targets) == 0 || home == "" || !strings.Contains(strings.ToLower(command), "authorized_k") {
		return false
	}
	sshDir := strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/") + "/.ssh"
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.WalkFactPrefix) {
			continue
		}
		if v == "" || v == "?" {
			continue
		}
		clean := strings.TrimRight(filepath.ToSlash(filepath.Clean(v)), "/")
		if clean == sshDir || strings.HasPrefix(clean, sshDir+"/") {
			return true
		}
	}
	return false
}

func v2ClientWalkTargetsAllOrdinary(targets map[string]string, home string) bool {
	sshDir := ""
	if home != "" {
		sshDir = strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/") + "/.ssh"
	}
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") && !strings.HasPrefix(k, hookpaths.WalkFactPrefix) {
			continue
		}
		if v == "" || v == "?" {
			return false
		}
		sl := strings.TrimRight(filepath.ToSlash(filepath.Clean(v)), "/")
		if sshDir != "" && (sl == sshDir || strings.HasPrefix(sl, sshDir+"/")) {
			return false
		}
		for _, bad := range []string{"/.ssh/authorized_keys", "/.defenseclaw/", "/.claude/settings.json", "/.codex/hooks.json"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
	}
	return targets[hookpaths.CWDKey] != ""
}
