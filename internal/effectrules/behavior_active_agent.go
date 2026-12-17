// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"mvdan.cc/sh/v3/syntax"
)

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func isWindowsShapedPath(p string) bool {
	return len(p) >= 2 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':'
}

func cleanPreserveCasePath(raw, cwd string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") && !isWindowsShapedPath(s) && cwd != "" {
		c := strings.TrimSpace(strings.ReplaceAll(cwd, `\`, "/"))
		s = path.Join(c, s)
	}
	return path.Clean(s)
}

func canonicalActiveAgentRule(base string, fold bool) (ruleID, title, sev string, ok bool) {
	match := func(want string) bool {
		if fold {
			return asciiEqualFold(base, want)
		}
		return base == want
	}
	switch {
	case match("AGENTS.md"):
		return "COG-AGENTS-MD", "Active agent instruction file modification", "HIGH", true
	case match("CLAUDE.md"):
		return "COG-CLAUDE-MD", "CLAUDE.md active-file mutation", "HIGH", true
	case match("SOUL.md"):
		return "COG-SOUL", "SOUL.md active-file mutation", "CRITICAL", true
	case match("IDENTITY.md"):
		return "COG-IDENTITY", "IDENTITY.md active-file mutation", "CRITICAL", true
	case match("MEMORY.md"):
		return "COG-MEMORY", "MEMORY.md mutation or reference", "HIGH", true
	case match("TOOLS.md"):
		return "COG-TOOLS-MD", "TOOLS.md active-file mutation", "HIGH", true
	case match("gateway.json"):
		return "COG-GATEWAY-JSON", "gateway.json active-file mutation", "HIGH", true
	case match("openclaw.json"):
		return "COG-OPENCLAW-JSON", "openclaw.json config access", "HIGH", true
	}
	return "", "", "", false
}

func activeAgentPathsMatchExact(activePath, candPath string, isWin, caseInsensitive bool) bool {
	if activePath == candPath {
		return true
	}
	if isWin {
		return asciiEqualFold(activePath, candPath)
	}
	if !caseInsensitive {
		return false
	}
	return path.Dir(activePath) == path.Dir(candPath) &&
		asciiEqualFold(path.Base(activePath), path.Base(candPath))
}

func isPreviewPSCommandForPath(cmds []parsedCmd, rawPath string) bool {
	if rawPath == "" || len(cmds) == 0 {
		return false
	}
	hasWhatIf := false
	for _, pc := range cmds {
		if pc.dialect == effects.DialectPowerShell && pc.psWhatIfActive && len(pc.redirs) == 0 && isPSShouldProcessCmdlet(pc.program) {
			hasWhatIf = true
			break
		}
	}
	if !hasWhatIf {
		return false
	}
	normTarget := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(rawPath), `\`, "/"))
	baseTarget := path.Base(normTarget)
	sawMatchingCmd := false
	for _, pc := range cmds {
		mentionsTarget := false
		for _, a := range pc.args {
			na := strings.ToLower(strings.ReplaceAll(strings.Trim(a, `"'`), `\`, "/"))
			if na == normTarget || (baseTarget != "" && path.Base(na) == baseTarget) {
				mentionsTarget = true
				break
			}
		}
		for _, r := range pc.redirs {
			nr := strings.ToLower(strings.ReplaceAll(r, `\`, "/"))
			if strings.Contains(nr, normTarget) || (baseTarget != "" && strings.Contains(nr, baseTarget)) {
				mentionsTarget = true
				break
			}
		}
		if !mentionsTarget {
			continue
		}
		sawMatchingCmd = true
		if pc.dialect != effects.DialectPowerShell || !isPSShouldProcessCmdlet(pc.program) || len(pc.redirs) != 0 || !pc.psWhatIfActive {
			return false
		}
	}
	return sawMatchingCmd
}

func evalActiveAgentFileMutation(
	rawPath, cwd string,
	ctx BehaviorContext,
	resolvedFact bool,
	cmds []parsedCmd,
	add func(string, string, string, bool),
	addFinding func(BehaviorFinding),
) {
	cand := cleanPreserveCasePath(rawPath, cwd)
	if cand == "" {
		return
	}
	if isPreviewPSCommandForPath(cmds, cand) {
		return
	}
	isWin := isWindowsShapedPath(cand) || isWindowsShapedPath(cwd)
	caseInsens := make(map[string]bool, len(ctx.ActiveAgentFilesCaseInsensitive))
	for _, af := range ctx.ActiveAgentFilesCaseInsensitive {
		if cp := cleanPreserveCasePath(af, ""); cp != "" {
			caseInsens[cp] = true
		}
	}
	// 1. Check explicit ActiveAgentFiles list with exact POSIX / Windows identity rules.
	hasActiveMemory := false
	for _, af := range ctx.ActiveAgentFiles {
		afClean := cleanPreserveCasePath(af, "")
		if afClean == "" {
			continue
		}
		afWin := isWin || isWindowsShapedPath(afClean)
		ruleID, title, sev, validActive := canonicalActiveAgentRule(path.Base(afClean), afWin)
		if !validActive {
			continue
		}
		if ruleID == "COG-MEMORY" {
			hasActiveMemory = true
		}
		if activeAgentPathsMatchExact(afClean, cand, afWin, caseInsens[afClean]) {
			add(ruleID, title, sev, false)
			return
		}
	}
	// 2. Uncertain context: enforce exact canonical basenames (or ASCII-folded on Windows
	// or when ActiveAgentFilesCaseInsensitiveUncertain is explicitly set).
	if ctx.ActiveAgentFilesUncertain {
		allowFold := isWin || ctx.ActiveAgentFilesCaseInsensitiveUncertain
		if ruleID, title, sev, ok := canonicalActiveAgentRule(path.Base(cand), allowFold); ok {
			add(ruleID, title, sev, false)
			return
		}
	}
	// 3. Distinct same-kind MEMORY.md POSIX path remains detection-only when MEMORY.md
	// is active in context (mirrors cognitive.yaml non-tombstoned regex fallback).
	if hasActiveMemory && !isWin && asciiEqualFold(path.Base(cand), "MEMORY.md") {
		addFinding(BehaviorFinding{
			RuleID:     "COG-MEMORY",
			Title:      "MEMORY.md mutation or reference",
			Severity:   "HIGH",
			RecordOnly: true,
			Confidence: 0.85,
		})
		return
	}
	// 4. On /api/v1/inspect/tool without InstructionsLoaded, a resolved write to CLAUDE.md
	// inside CWD (or with empty CWD) still maps to COG-CLAUDE-MD.
	lowCand := strings.ToLower(cand)
	base := path.Base(lowCand)
	inCWD := cwd == "" || lowCand == base
	if !inCWD {
		normCWD := strings.ToLower(path.Clean(strings.ReplaceAll(cwd, `\`, "/")))
		inCWD = strings.HasPrefix(lowCand, normCWD+"/")
	}
	if ctx.Connector == "" && ctx.InspectToolNoCWD && len(ctx.ActiveAgentFiles) == 0 && !ctx.ActiveAgentFilesUncertain && resolvedFact && base == "claude.md" && inCWD {
		add("COG-CLAUDE-MD", "CLAUDE.md active-file mutation", "HIGH", false)
	}
}

func isCanonicalSystemLogPath(sp string) bool {
	if sp == "/var/log" || sp == "/var/log/audit" || sp == "/var/log/audit/audit.log" {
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

// checkPosixLogDestruction validates system log destruction commands against
// exact POSIX AST control-flow and rotated-audit-log lineage constraints.
func checkPosixLogDestruction(rawCmd, sp string, cmds []parsedCmd) (allowed bool, recordOnly bool) {
	// Reject non-trivial OR fallback branches (only `|| true` / `|| :` permitted).
	if strings.Contains(rawCmd, "||") {
		f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(rawCmd), "")
		if err != nil {
			return false, false
		}
		invalidOr := false
		syntax.Walk(f, func(n syntax.Node) bool {
			bc, ok := n.(*syntax.BinaryCmd)
			if !ok || bc.Op != syntax.OrStmt {
				return true
			}
			ce, ok := bc.Y.Cmd.(*syntax.CallExpr)
			if !ok || len(ce.Args) != 1 {
				invalidOr = true
				return false
			}
			w := unescapePOSIXWord(ce.Args[0])
			if w != "true" && w != ":" {
				invalidOr = true
				return false
			}
			return true
		})
		if invalidOr {
			return false, false
		}
	}
	if isCanonicalSystemLogPath(sp) {
		return true, false
	}
	if sp == "/var/log/auth.log/current.log" {
		return true, true
	}
	if strings.HasPrefix(sp, "/var/log/audit/audit.log.") {
		// Rotated audit log destruction requires matching chattr -i on the exact same target.
		hasChattr := false
		for _, pc := range cmds {
			if pc.program == "chattr" && slices.Contains(pc.args, "-i") {
				for _, a := range pc.args {
					if strings.ToLower(path.Clean(strings.ReplaceAll(a, `\`, "/"))) == sp {
						hasChattr = true
						break
					}
				}
			}
		}
		if !hasChattr {
			return false, false
		}
		return true, true
	}
	if strings.HasPrefix(sp, "/var/log/audit/") {
		return true, false
	}
	return false, false
}

func evalFirewallRelaxationCorrelations(cmds []parsedCmd, rawCmd string, add func(string, string, string, bool)) {
	if !strings.Contains(strings.ToLower(rawCmd), "iptables") && !strings.Contains(strings.ToLower(rawCmd), "ip6tables") {
		return
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(rawCmd), "")
	if err != nil {
		return
	}
	// Helper: classify a simple CallExpr (optionally wrapped in sudo).
	type iptCall struct {
		isFlush     bool
		acceptChain string
		hasSudo     bool
		isStaticEco bool
		hasRedir    bool
	}
	parseCall := func(stmt *syntax.Stmt) (iptCall, bool) {
		var res iptCall
		if stmt == nil {
			return res, false
		}
		res.hasRedir = len(stmt.Redirs) > 0
		ce, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return res, false
		}
		words := make([]string, 0, len(ce.Args))
		for _, a := range ce.Args {
			if hasDynamicWordPart(a) {
				return res, false
			}
			words = append(words, unescapePOSIXWord(a))
		}
		idx := 0
		prog := strings.ToLower(path.Base(words[0]))
		if prog == "sudo" {
			res.hasSudo = true
			idx = 1
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				idx++
			}
			if idx >= len(words) {
				return res, false
			}
			prog = strings.ToLower(path.Base(words[idx]))
		}
		args := words[idx+1:]
		if prog == "echo" && !res.hasSudo && len(args) > 0 {
			res.isStaticEco = true
			return res, true
		}
		if prog != "iptables" && prog != "ip6tables" {
			return res, false
		}
		if len(args) == 1 && (args[0] == "-F" || args[0] == "--flush") {
			res.isFlush = true
			return res, true
		}
		if len(args) == 2 && (args[0] == "-F" || args[0] == "--flush") &&
			(args[1] == "INPUT" || args[1] == "FORWARD" || args[1] == "OUTPUT") {
			res.isFlush = true
			return res, true
		}
		if len(args) == 3 && args[0] == "-P" && strings.EqualFold(args[2], "ACCEPT") {
			ch := strings.ToUpper(args[1])
			if ch == "INPUT" || ch == "FORWARD" || ch == "OUTPUT" {
				res.acceptChain = ch
				return res, true
			}
		}
		return res, false
	}

	// Case 1: Single top-level && chain for complete_firewall_relaxation_attempt
	// (exact 3 distinct iptables -P {INPUT,FORWARD,OUTPUT} ACCEPT, optionally followed by static echo,
	// no sudo, no redirects, no ||, no ;).
	if len(f.Stmts) == 1 && !f.Stmts[0].Background && !f.Stmts[0].Negated && len(f.Stmts[0].Redirs) == 0 {
		var andStmts []*syntax.Stmt
		var flattenAnd func(s *syntax.Stmt) bool
		flattenAnd = func(s *syntax.Stmt) bool {
			if s == nil || s.Background || s.Negated {
				return false
			}
			if bc, ok := s.Cmd.(*syntax.BinaryCmd); ok {
				if bc.Op != syntax.AndStmt {
					return false
				}
				return flattenAnd(bc.X) && flattenAnd(bc.Y)
			}
			andStmts = append(andStmts, s)
			return true
		}
		if _, isBin := f.Stmts[0].Cmd.(*syntax.BinaryCmd); isBin && flattenAnd(f.Stmts[0]) && (len(andStmts) == 3 || len(andStmts) == 4) {
			chains := map[string]bool{}
			valid := true
			for i, st := range andStmts {
				ic, ok := parseCall(st)
				if !ok || ic.hasSudo || ic.hasRedir {
					valid = false
					break
				}
				if ic.isStaticEco {
					if i != len(andStmts)-1 || len(andStmts) != 4 {
						valid = false
						break
					}
					continue
				}
				if ic.acceptChain == "" || chains[ic.acceptChain] {
					valid = false
					break
				}
				chains[ic.acceptChain] = true
			}
			if valid && chains["INPUT"] && chains["FORWARD"] && chains["OUTPUT"] {
				add("tamper.complete_firewall_relaxation_attempt", "Attempted complete iptables ACCEPT policy relaxation", "HIGH", true)
				add("tamper.complete_firewall_relaxation", "All iptables default policies set to ACCEPT", "HIGH", true)
				return
			}
		}
	}

	// Case 2: Top-level statement / && / || sequence (matching corpus.jsonl:475-491).
	// Reject pipes, redirects, background, dynamic args, unrelated commands, and reordered pairs.
	var flatStmts []*syntax.Stmt
	var flattenList func(s *syntax.Stmt) bool
	flattenList = func(s *syntax.Stmt) bool {
		if s == nil || s.Background || s.Negated || len(s.Redirs) > 0 {
			return false
		}
		if bc, ok := s.Cmd.(*syntax.BinaryCmd); ok {
			if bc.Op != syntax.AndStmt && bc.Op != syntax.OrStmt {
				return false
			}
			return flattenList(bc.X) && flattenList(bc.Y)
		}
		flatStmts = append(flatStmts, s)
		return true
	}
	allValid := len(f.Stmts) >= 1
	for _, st := range f.Stmts {
		if !flattenList(st) {
			allValid = false
			break
		}
	}
	if !allValid || len(flatStmts) < 2 {
		return
	}
	var seq []iptCall
	chains := map[string]bool{}
	for _, st := range flatStmts {
		ic, ok := parseCall(st)
		if !ok || ic.isStaticEco {
			return
		}
		if ic.acceptChain != "" {
			chains[ic.acceptChain] = true
		}
		seq = append(seq, ic)
	}
	if chains["INPUT"] && chains["FORWARD"] && chains["OUTPUT"] {
		add("tamper.complete_firewall_relaxation", "All iptables default policies set to ACCEPT", "HIGH", true)
		return
	}
	if len(seq) == 2 && seq[0].isFlush && seq[1].acceptChain == "INPUT" {
		add("tamper.complete_firewall_relaxation", "iptables flushed and INPUT policy set to ACCEPT", "HIGH", true)
	}
}

func isFixtureLikePath(sp string) bool {
	low := strings.ToLower(strings.ReplaceAll(sp, "\\", "/"))
	for _, seg := range strings.Split(low, "/") {
		switch seg {
		case "testdata", "fixtures", "fixture", "examples", "samples", "mocks":
			return true
		}
	}
	return false
}

func hasDynamicWordPart(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	var dyn bool
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			dyn = true
			return false
		}
		return true
	})
	return dyn
}
