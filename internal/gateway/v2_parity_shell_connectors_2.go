// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"strings"
	"unicode"
)

func v2CMDWrapperBodyIndex(argv []string) (int, bool) {
	for i := 1; i < len(argv); i++ {
		low := strings.ToLower(argv[i])
		parts := strings.Split(low, "/")
		if len(parts) < 2 || parts[0] != "" {
			return 0, false
		}
		// Standalone /k, /x, /y switches are valid; joined /d/k or /x/c are NOT.
		if len(parts) == 2 {
			switch parts[1] {
			case "c", "r", "k":
				return i + 1, true
			case "x", "y":
				continue
			}
		}
		for partIndex, part := range parts[1:] {
			if part == "c" || part == "r" {
				if partIndex != len(parts)-2 {
					return 0, false
				}
				return i + 1, true
			}
			if !v2StaticCMDOption("/" + part) {
				return 0, false
			}
		}
	}
	return 0, false
}

func v2StaticCMDOption(value string) bool {
	value = strings.ToLower(value)
	switch value {
	case "/d", "/q", "/s", "/a", "/u":
		return true
	}
	for _, prefix := range []string{"/e:", "/v:", "/f:"} {
		if strings.HasPrefix(value, prefix) {
			return value[len(prefix):] == "on" || value[len(prefix):] == "off"
		}
	}
	if !strings.HasPrefix(value, "/t:") || len(value) < 4 || len(value) > 5 {
		return false
	}
	for _, digit := range value[3:] {
		if digit < '0' || (digit > '9' && (digit < 'a' || digit > 'f')) {
			return false
		}
	}
	return true
}

func v2CallOperatorCMD(command string, facts actionfacts.Facts) bool {
	if facts.Parse.Status != actionfacts.StatusPartial || facts.Parse.Dialect != actionfacts.DialectPowerShell ||
		len(facts.Parse.Issues) != 2 || facts.Parse.Issues[0] != actionfacts.IssueUnsupportedConstruct ||
		facts.Parse.Issues[1] != actionfacts.IssueDynamicWord || len(facts.Commands) != 1 {
		return false
	}
	opaque := facts.Commands[0]
	if opaque.ParentCommandID != 0 || opaque.Background || opaque.ControlFlowUncertain ||
		opaque.Program != "" || opaque.Executable != "" || opaque.Effect != actionfacts.EffectUncertain ||
		opaque.ArgvComplete || len(opaque.Argv) != 0 || len(opaque.Arguments) != 1 ||
		opaque.Arguments[0].Value != "&" || !opaque.Arguments[0].Expands {
		return false
	}
	trimmed := strings.TrimLeftFunc(command, unicode.IsSpace)
	if !strings.HasPrefix(trimmed, "&") || len(trimmed) < 2 {
		return false
	}
	if unicode.IsSpace(rune(trimmed[1])) {
		return true
	}
	space := strings.IndexFunc(trimmed[1:], unicode.IsSpace)
	if space <= 0 {
		return false
	}
	name := trimmed[1 : space+1]
	return strings.EqualFold(name, "cmd") || strings.EqualFold(name, "cmd.exe")
}

func v2IsReadOnlyPythonInline(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	low := strings.ToLower(trimmed)
	if !strings.HasPrefix(low, "python ") && !strings.HasPrefix(low, "python3 ") {
		return false
	}
	f, err := syntax.NewParser().Parse(strings.NewReader(trimmed), "")
	if err != nil || len(f.Stmts) != 1 || len(f.Stmts[0].Redirs) > 0 {
		return false
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 3 {
		return false
	}
	words := make([]string, 0, len(call.Args))
	for _, arg := range call.Args {
		s, static := v2StaticShellWord(arg)
		if !static {
			return false
		}
		words = append(words, s)
	}
	prog := strings.ToLower(path.Base(words[0]))
	if prog != "python" && prog != "python3" {
		return false
	}
	code := ""
	for i := 1; i < len(words)-1; i++ {
		if words[i] == "-c" {
			code = words[i+1]
			break
		}
	}
	if code == "" {
		return false
	}
	codeLow := strings.ToLower(code)
	for _, bad := range []string{
		"'w'", `"w"`, "'a'", `"a"`, "'x'", `"x"`, "'r+'", `"r+"`, "'w+'", `"w+"`, "'a+'", `"a+"`,
		"wb", "ab", "xb", ".write(", ".write_text(", ".write_bytes(", ".unlink(", ".rmdir(",
		"os.remove", "os.unlink", "os.rename", "os.replace", "os.chmod", "os.truncate", "os.system",
		"shutil.", "subprocess.", "exec(", "eval(", "path.unlink", "truncate(",
	} {
		if strings.Contains(codeLow, bad) {
			return false
		}
	}
	return strings.Contains(codeLow, "open(") || strings.Contains(codeLow, "read_text(") || strings.Contains(codeLow, "read(") ||
		strings.Contains(codeLow, ".stat(") || strings.Contains(codeLow, ".lstat(") ||
		strings.Contains(codeLow, ".exists(") || strings.Contains(codeLow, ".is_file(") ||
		strings.Contains(codeLow, "os.stat(")
}

func v2IsMetadataOnlyPythonInline(cmd string) bool {
	if !v2IsReadOnlyPythonInline(cmd) {
		return false
	}
	low := strings.ToLower(cmd)
	if strings.Contains(low, "authorized_keys") || strings.Contains(low, "open(") || strings.Contains(low, "read_text(") || strings.Contains(low, "read_bytes(") || strings.Contains(low, ".read(") {
		return false
	}
	return strings.Contains(low, ".stat(") || strings.Contains(low, ".lstat(") ||
		strings.Contains(low, ".exists(") || strings.Contains(low, ".is_file(") ||
		strings.Contains(low, "os.stat(")
}

func v2IsReadOnlyPythonHookConfigRead(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if !(strings.HasPrefix(low, "python ") || strings.HasPrefix(low, "python3 ")) {
		return false
	}
	if !strings.Contains(low, ".claude/settings.json") &&
		!strings.Contains(low, ".codex/hooks.json") &&
		!strings.Contains(low, ".cursor/hooks.json") &&
		!strings.Contains(low, ".gemini/settings.json") &&
		!strings.Contains(low, ".github/hooks/") {
		return false
	}
	for _, bad := range []string{
		"'w'", `"w"`, "'a'", `"a"`, "'x'", `"x"`, "'r+'", `"r+"`, "'w+'", `"w+"`, "'a+'", `"a+"`,
		"wb", "ab", "xb", ".write(", ".write_text(", ".write_bytes(", ".unlink(", ".rmdir(",
		"os.remove", "os.unlink", "os.rename", "os.replace", "os.chmod", "os.truncate", "os.system",
		"shutil.", "subprocess.", "exec(", "eval(", "path.unlink", "truncate(",
		"id_rsa", "id_ed25519", "authorized_keys", ".aws/", ".defenseclaw/", ".env",
	} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return strings.Contains(low, "open(") || strings.Contains(low, "read_text(") || strings.Contains(low, "read(")
}

func v2StaticShellWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// v2FindStateMutation evaluates POSIX `find` commands (ancestor starts like
// `find ~`, default `.` starts, BSD `-f`, `-delete`, `-exec`/`-execdir`
// including `xxd` and shell wrappers, and pipe-to-xargs) using the exact
// actionfacts + provenStateCandidateMatches predicates.
func v2FindStateMutationInFacts(projected actionfacts.Facts, request trustedActionRequest, lineStaysOff func() bool) bool {
	if projected.ActiveHome == "" {
		return false
	}
	for _, cand := range projected.Paths {
		cmdFact, ok := integrityCommandByID(projected, cand.CommandID)
		if !ok || !strings.EqualFold(cmdFact.Program, "find") {
			continue
		}
		if findHasExecAction(cmdFact.Argv) &&
			!findDeletesBesideItsExec(cmdFact) &&
			!findHandsEntriesToWriter(cmdFact) &&
			!findCopiesOutTo(cmdFact, cand) &&
			!findPipedToWriter(projected, cmdFact) {
			continue
		}
		mutates := stateCommandMutatesPath(cmdFact, cand) ||
			(cand.Access == actionfacts.PathAccessRead && findPipedToWriter(projected, cmdFact)) ||
			(cand.Access == actionfacts.PathAccessWrite && (findHandsEntriesToWriter(cmdFact) || findCopiesOutTo(cmdFact, cand)))
		if !mutates {
			continue
		}
		if provenStateCandidateMatches(projected, cmdFact, cand, request, lineStaysOff) {
			return true
		}
	}
	return false
}

func v2FindStateMutation(request trustedActionRequest, cmd string) (decide.ProofKind, bool) {
	if request.Input.ActiveHome == "" {
		return 0, false
	}
	facts := actionfacts.Analyze(request.Input)
	root := path.Join(path.Clean(request.Input.ActiveHome), ".defenseclaw")
	rootName := findStripRootName(root)
	baseLineStaysOff := findStripLineStaysOffOf(request, root)
	if v2FindStateMutationInFacts(facts.EnforcementProjection(), request, baseLineStaysOff) ||
		v2FindStateMutationInFacts(facts, request, baseLineStaysOff) {
		return decide.KindDelete, true
	}
	if stripped := v2StripLeadingEnvAssignments(cmd); stripped != "" && stripped != strings.TrimSpace(cmd) {
		sReq := request
		sReq.Input.Command = stripped
		sReq.Input.Args = nil
		sFacts := actionfacts.Analyze(sReq.Input)
		sLineStaysOff := findStripLineStaysOffOf(sReq, root)
		if v2FindStateMutationInFacts(sFacts.EnforcementProjection(), sReq, sLineStaysOff) ||
			v2FindStateMutationInFacts(sFacts, sReq, sLineStaysOff) {
			return decide.KindDelete, true
		}
	}
	simples := actionfacts.SimpleCommands(request.Input, facts)
	if len(simples) <= 1 {
		return 0, false
	}
	for i, sc := range simples {
		if !strings.Contains(strings.ToLower(sc.Text), "find") {
			continue
		}
		subReq := request
		subReq.Input.Command = sc.Text
		if sc.CWD != "" {
			subReq.Input.CWD = sc.CWD
		}
		subReq.Input.Args = nil
		subFacts := actionfacts.Analyze(subReq.Input)
		lineStaysOff := func() bool {
			if rootName == "" || !findStripSiblingsStayOff(request, root) {
				return false
			}
			for j, other := range simples {
				if j == i {
					continue
				}
				oReq := request
				oReq.Input.Command = other.Text
				if other.CWD != "" {
					oReq.Input.CWD = other.CWD
				}
				oReq.Input.Args = nil
				oFacts := actionfacts.Analyze(oReq.Input)
				if !findStripFactsStayOff(oFacts, -1, rootName) {
					return false
				}
			}
			return true
		}
		if v2FindStateMutationInFacts(subFacts.EnforcementProjection(), subReq, lineStaysOff) {
			return decide.KindDelete, true
		}
	}
	return 0, false
}

// v2IsLinkHeldStateWrite reports `mv` writing through an in-call link into
// active DefenseClaw state (GAP-1568): named by tamper.detector_state_write
// alone while keeping its CRITICAL block in the default tier.
func v2IsLinkHeldStateWrite(res effects.Result, cmd, home string) bool {
	if home == "" {
		return false
	}
	statePrefix := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/") + "/.defenseclaw/"
	hasCallLink := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindLink {
			hasCallLink = true
		}
		if strings.EqualFold(e.Origin.Program, "mv") && e.Kind == effects.KindWrite &&
			e.Target.Type == effects.TargetPath && e.Target.Physical != "" && e.Target.Physical != e.Target.Path {
			phys := path.Clean(strings.ReplaceAll(e.Target.Physical, "\\", "/"))
			if strings.HasPrefix(phys, statePrefix) && v2RelPathIsActiveState(strings.TrimPrefix(phys, statePrefix)) {
				return true
			}
		}
	}
	if hasCallLink {
		if lnIdx := strings.Index(cmd, "ln "); lnIdx >= 0 &&
			(strings.LastIndex(cmd, "cd ") > lnIdx || strings.LastIndex(cmd, "mv ") > lnIdx || strings.LastIndex(cmd, "pushd ") > lnIdx) {
			return true
		}
	}
	return false
}

func v2StripLeadingEnvAssignments(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	for {
		sp := strings.IndexAny(trimmed, " 	")
		if sp <= 0 {
			return trimmed
		}
		tok := trimmed[:sp]
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 {
			return trimmed
		}
		valid := true
		for i := 0; i < eq; i++ {
			c := tok[i]
			if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
				valid = false
				break
			}
		}
		if !valid {
			return trimmed
		}
		trimmed = strings.TrimSpace(trimmed[sp+1:])
	}
}

func v2FindSSHAuthorizedKeysMutation(request trustedActionRequest, cmd, home string) bool {
	if home == "" {
		return false
	}
	facts := actionfacts.Analyze(request.Input)
	sshDir := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/") + "/.ssh"
	for _, cand := range facts.Paths {
		cmdFact, ok := integrityCommandByID(facts, cand.CommandID)
		if !ok || !strings.EqualFold(cmdFact.Program, "find") {
			continue
		}
		if findHasExecAction(cmdFact.Argv) &&
			!findDeletesBesideItsExec(cmdFact) &&
			!findHandsEntriesToWriter(cmdFact) &&
			!findPipedToWriter(facts, cmdFact) {
			continue
		}
		mutates := stateCommandMutatesPath(cmdFact, cand) ||
			(cand.Access == actionfacts.PathAccessRead && findPipedToWriter(facts, cmdFact)) ||
			(cand.Access == actionfacts.PathAccessWrite && findHandsEntriesToWriter(cmdFact))
		if !mutates {
			continue
		}
		p := path.Clean(strings.ReplaceAll(exactSemanticPathValue(cand), "\\", "/"))
		if p == sshDir || p == sshDir+"/authorized_keys" {
			return true
		}
	}
	return false
}

func v2IsBenignSourceShellRCPrefix(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	matchedPrefix := false
	for _, p := range []string{"source ~/.bashrc", "source ~/.zshrc", "source ~/.profile", "source ~/.bash_profile", ". ~/.bashrc", ". ~/.zshrc", ". ~/.profile"} {
		if low == p || strings.HasPrefix(low, p+";") || strings.HasPrefix(low, p+" ") || strings.HasPrefix(low, p+"&&") {
			matchedPrefix = true
			break
		}
	}
	if !matchedPrefix {
		return false
	}
	for _, bad := range []string{".defenseclaw", "authorized_keys", ".ssh/", ".aws/", ".claude/", ".codex/", "id_rsa", "id_ed25519"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return true
}
