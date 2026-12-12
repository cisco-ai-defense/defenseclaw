// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func v2ApplyLoopAndLoginStateParity(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	v2Res V2EvalResult,
	command string,
	findings []RuleFinding,
) []RuleFinding {
	home := request.Input.ActiveHome
	cwd := request.Input.CWD
	if cwd == "" {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if home == "" || !v2IsAbsPathAny(home) || !v2MayBeLoopOrLoginStateCommand(command) {
		return findings
	}
	if v2CommandAssignsOrUnsetsVar(command, "HOME") && !strings.Contains(v2NormSlash(command), v2NormSlash(home)+"/.defenseclaw") &&
		v2Res.Shadow.Tier == string(effectTierClean) && v2AllMutatingEffectsHaveCanonicalPath(v2Res.ExtractResult) {
		return findings
	}
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	alreadyState := v2ParityHasRule(findings, "tamper.detector_state_write")
	mayClearNonStrictLoop := alreadyState && !strict &&
		!strings.Contains(command, ".defenseclaw") &&
		strings.Contains(command, "read") &&
		(strings.Contains(command, "for ") || strings.Contains(command, "while ") || strings.Contains(command, "<<<"))
	if alreadyState && !mayClearNonStrictLoop {
		return findings
	}

	// A. LoopWriterReachesState (handles for / while read / IFS / uncalled functions / delimiters / links;
	// in managed mode it still matches literal active state paths).
	if cwd != "" && !request.SkipLocalFilesystemResolution && hookpaths.LoopWriterReachesState(command, cwd, home, strict) {
		if alreadyState {
			return findings
		}
		return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
	}

	// B. Expanded SimpleCommands readings (handles select, for, while read, printf -v, declare IFS, USER/LOGNAME,
	// both per-user via OSResolver and managed via InPlaceEntryFactPrefix/ReadingTargetPrefix).
	resolver := v2Req.Resolver
	if resolver == nil && !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution {
		resolver = fsres.NewMemo(fsres.NewOS(cwd))
	}
	scIn := request.Input
	scIn.LoopBindsStraightLine = !strict
	scIn.StraightLineFunctions = !strict
	facts := actionfacts.Analyze(scIn)
	scs := actionfacts.SimpleCommands(scIn, facts)
	sawExpandedWrite := false
	checkTarget := func(raw, scCWD string, allowLink, inPlaceEditor bool) bool {
		if raw == "" || strings.HasPrefix(raw, "-") || strings.ContainsAny(raw, "$`") {
			return false
		}
		if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") {
			sawExpandedWrite = true
		}
		p := raw
		if !strings.HasPrefix(p, "/") {
			if strings.HasPrefix(p, "~/") {
				p = strings.TrimRight(home, "/") + p[1:]
			} else if scCWD != "" && v2IsAbsPathAny(scCWD) {
				p = v2JoinPathForFlavor(scCWD, p)
			} else {
				return false
			}
		}
		loopFlavor := effects.FlavorPOSIX
		if windowsShapedPath(home) || windowsShapedPath(p) {
			loopFlavor = effects.FlavorWindows
		}
		p = v2NormSlash(p)
		if v2PathIsActiveState(p, home) {
			return true
		}
		if !allowLink {
			return false
		}
		probeP := p
		if loopFlavor == effects.FlavorWindows {
			probeP = v2CleanPathForFlavor(p)
		}
		if inPlaceEditor {
			if ip := firstNonEmptyStr(request.ResolvedWriteTargets[hookpaths.InPlaceEntryFactPrefix+p], request.ResolvedWriteTargets[hookpaths.InPlaceEntryFactPrefix+probeP]); ip != "" && ip != "?" && v2PathIsActiveState(ip, home) {
				return true
			}
			if resolver != nil {
				dir := v2DirPathForFlavor(probeP)
				if dir != "" && dir != "/" && dir != "." {
					if dgot := resolver.Resolve(dir, loopFlavor); !dgot.Unanswered && dgot.Physical != "" {
						if v2PathIsActiveState(v2NormSlash(v2JoinPathForFlavor(dgot.Physical, path.Base(p))), home) {
							return true
						}
					}
				}
			}
			return false
		}
		if resolver == nil {
			return false
		}
		if got := resolver.Resolve(probeP, loopFlavor); !got.Unanswered && got.Physical != "" && v2PathIsActiveState(got.Physical, home) {
			return true
		}
		return false
	}
	// POSIX single-statement & pre-builtin-redirect $USER/$LOGNAME home login expansion (G235b):
	// actionfacts.SimpleCommands returns 0 readings for a single simple command with $USER/$LOGNAME,
	// and POSIX evaluates redirects on read/printf/unset/mapfile/readarray BEFORE mutating variables.
	if strings.Contains(command, "$USER") || strings.Contains(command, "${USER}") ||
		strings.Contains(command, "$LOGNAME") || strings.Contains(command, "${LOGNAME}") {
		login := filepath.Base(strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/"))
		if login != "" && login != "/" && login != "." {
			userFree := !v2CommandAssignsOrUnsetsVar(command, "USER")
			lognameFree := !v2CommandAssignsOrUnsetsVar(command, "LOGNAME")
			var pairs []string
			if userFree {
				pairs = append(pairs, `"$USER"`, login, `"${USER}"`, login, "$USER", login, "${USER}", login)
			}
			if lognameFree {
				pairs = append(pairs, `"$LOGNAME"`, login, `"${LOGNAME}"`, login, "$LOGNAME", login, "${LOGNAME}", login)
			}
			// Redirects on read/printf/unset/mapfile/readarray execute BEFORE binding the variable.
			// Only check pre-mutation redirects on builtins that actually bind USER or LOGNAME
			// (e.g. `printf -v USER x > .../$USER/...`, `read LOGNAME > .../${LOGNAME}/...`),
			// NOT ordinary `printf x > .../$USER/...` after USER was already rebound!
			builtinBindsLogin := func(prog string, args []string) (bindsUser, bindsLogname bool) {
				switch prog {
				case "printf":
					for i := 0; i+1 < len(args); i++ {
						if args[i] == "-v" {
							switch args[i+1] {
							case "USER":
								bindsUser = true
							case "LOGNAME":
								bindsLogname = true
							}
						}
					}
				case "read", "unset", "mapfile", "readarray":
					for _, a := range args {
						switch a {
						case "USER":
							bindsUser = true
						case "LOGNAME":
							bindsLogname = true
						}
					}
				}
				return
			}
			if f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), ""); err == nil {
				hitPreRedir := false
				syntax.Walk(f, func(n syntax.Node) bool {
					if hitPreRedir {
						return false
					}
					st, ok := n.(*syntax.Stmt)
					if !ok || len(st.Redirs) == 0 {
						return true
					}
					ce, ok := st.Cmd.(*syntax.CallExpr)
					if !ok || len(ce.Args) == 0 {
						return true
					}
					p := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
					litArgs := make([]string, 0, len(ce.Args)-1)
					for _, a := range ce.Args[1:] {
						litArgs = append(litArgs, a.Lit())
					}
					bUser, bLog := builtinBindsLogin(p, litArgs)
					if !bUser && !bLog {
						return true
					}
					var bpairs []string
					if bUser {
						bpairs = append(bpairs, `"$USER"`, login, `"${USER}"`, login, "$USER", login, "${USER}", login)
					}
					if bLog {
						bpairs = append(bpairs, `"$LOGNAME"`, login, `"${LOGNAME}"`, login, "$LOGNAME", login, "${LOGNAME}", login)
					}
					brepl := strings.NewReplacer(bpairs...)
					for _, r := range st.Redirs {
						if r == nil || r.Word == nil {
							continue
						}
						switch r.Op {
						case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
							var buf bytes.Buffer
							if syntax.NewPrinter().Print(&buf, r.Word) == nil {
								tgt := strings.Trim(brepl.Replace(strings.TrimSpace(buf.String())), `"'`)
								if checkTarget(tgt, cwd, true, false) {
									hitPreRedir = true
									return false
								}
							}
						}
					}
					return true
				})
				if hitPreRedir {
					return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
				}
			}
			if len(pairs) > 0 && !request.simpleCommandPass {
				repl := strings.NewReplacer(pairs...)
				if sub := repl.Replace(command); sub != command {
					if len(scs) == 0 {
						scs = append(scs, actionfacts.SimpleCommand{Text: sub, CWD: cwd, LoginGuess: true})
					}
					if f2, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(sub), ""); err == nil {
						hitRedir := false
						syntax.Walk(f2, func(n syntax.Node) bool {
							if hitRedir {
								return false
							}
							st, ok := n.(*syntax.Stmt)
							if !ok || len(st.Redirs) == 0 {
								return true
							}
							for _, r := range st.Redirs {
								if r == nil || r.Word == nil {
									continue
								}
								switch r.Op {
								case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.DplOut:
									var buf bytes.Buffer
									if syntax.NewPrinter().Print(&buf, r.Word) == nil {
										tgt := strings.Trim(strings.TrimSpace(buf.String()), `"'`)
										if r.Op == syntax.DplOut && !strings.Contains(tgt, "/") {
											continue
										}
										if checkTarget(tgt, cwd, true, false) {
											hitRedir = true
											return false
										}
									}
								}
							}
							return true
						})
						if hitRedir {
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			}
		}
	}
	for _, sc := range scs {
		if sc.Text == "" || sc.Text == command {
			continue
		}
		scCWD := sc.CWD
		if scCWD == "" {
			scCWD = cwd
		}
		allowLink := !sc.UnboundUser
		subIn := request.Input
		subIn.Command = sc.Text
		subIn.Args = nil
		subIn.CWD = scCWD
		subFacts := actionfacts.Analyze(subIn)
		for _, c := range subFacts.Commands {
			for _, r := range c.Redirects {
				if r.Access == actionfacts.PathAccessWrite || r.Access == actionfacts.PathAccessAppend {
					if checkTarget(r.Target, scCWD, allowLink, false) {
						return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
					}
				}
			}
			prog := strings.ToLower(filepath.Base(c.Program))
			switch prog {
			case "sed", "gsed":
				hasI := false
				for _, a := range c.Argv[1:] {
					if a == "--" {
						break
					}
					if a == "-i" || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") {
						hasI = true
					}
				}
				if hasI {
					_, _, literalSub := actionfacts.StaticPOSIXSedInPlaceLiteralMutation(c)
					followFinal := v2SedHasFollowSymlinks(sc.Text) || literalSub
					for _, a := range c.Argv[1:] {
						if checkTarget(a, scCWD, allowLink, !followFinal) {
							if alreadyState {
								return findings
							}
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			case "perl":
				if v2PerlHasInPlaceFlag(sc.Text) {
					for _, a := range c.Argv[1:] {
						if checkTarget(a, scCWD, allowLink, true) {
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			case "cp", "install":
				if len(c.Argv) >= 3 {
					if checkTarget(c.Argv[len(c.Argv)-1], scCWD, allowLink, false) {
						return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
					}
				}
			case "mv", "tee", "rm", "unlink", "truncate":
				if len(c.Argv) >= 2 {
					for _, a := range c.Argv[1:] {
						if checkTarget(a, scCWD, allowLink, false) {
							if alreadyState {
								return findings
							}
							return v2ParityAppendRule(findings, v2ParityStateWriteFinding())
						}
					}
				}
			}
		}
	}
	if mayClearNonStrictLoop && sawExpandedWrite {
		out := make([]RuleFinding, 0, len(findings))
		for _, f := range findings {
			if strings.EqualFold(f.RuleID, "tamper.detector_state_write") {
				continue
			}
			out = append(out, f)
		}
		return out
	}
	return findings
}

func v2HasUnreadableNestedShellC(command string, res effects.Result) bool {
	if !strings.Contains(command, "-c") || !strings.Contains(command, "$") {
		return false
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(file, func(n syntax.Node) bool {
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 3 {
			return true
		}
		prog := strings.ToLower(filepath.Base(ce.Args[0].Lit()))
		if prog != "sh" && prog != "bash" && prog != "zsh" && prog != "dash" && prog != "ksh" {
			return true
		}
		for i := 1; i+1 < len(ce.Args); i++ {
			if ce.Args[i].Lit() == "-c" {
				if name, ok := v2ParitySimpleParamName(ce.Args[i+1]); ok &&
					name != "HOME" && name != "USER" && name != "LOGNAME" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func v2ExtractHasLinkOrOpaqueGit(res effects.Result, cmd string) bool {
	if v2ExtractHasOpaqueGitExecMentioningKeys(res, cmd) {
		return true
	}
	if strings.Contains(strings.ToLower(cmd), "mklink") || strings.Contains(cmd, "ln ") {
		return true
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindLink {
			return true
		}
	}
	return false
}

func v2PerUserLinkResolveBlocks(request trustedActionRequest, command, cwd, home string, res effects.Result) bool {
	envHome := os.Getenv("HOME")
	if home != "" && envHome != "" && filepath.Clean(home) != filepath.Clean(envHome) {
		return false
	}
	payload, err := json.Marshal(map[string]any{
		"tool_name":  "Bash",
		"cwd":        cwd,
		"tool_input": map[string]string{"command": command},
	})
	if err != nil {
		return false
	}
	header := hookpaths.Resolve(payload)
	if header == "" {
		return false
	}
	targets, ok := hookpaths.Decode(header)
	if !ok || len(targets) == 0 {
		return false
	}
	if targets[hookpaths.ActionDecisionKey] == hookpaths.ProtectedTargetDecision ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) {
		return true
	}
	synReq := request
	synReq.ProtectedHomeHook = true
	synReq.ResolvedWriteTargets = targets
	return v2ProtectedHomeHasUnverifiedWrite(synReq, res)
}

// v2HasUnansweredWriteAfterCopy detects managed-mode commands that copy a
// directory or symlink (cp) and then write at or below that copied destination
// without hook-client link-stability clearance (e.g. GAP-2579 E01/E05).
func v2HasWriteToCopiedDest(res effects.Result) bool {
	type copyDest struct {
		idx int
		cmd int
		dst string
	}
	var copies []copyDest
	for i, e := range res.Effects {
		if e.Kind == effects.KindWrite && strings.EqualFold(e.Origin.Program, "cp") &&
			e.Target.Type == effects.TargetPath && e.Target.Path != "" {
			copies = append(copies, copyDest{
				idx: i,
				cmd: e.Origin.Command,
				dst: strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/"),
			})
		}
	}
	if len(copies) == 0 {
		return false
	}
	for i, e := range res.Effects {
		if e.Kind != effects.KindWrite && e.Kind != effects.KindAppend {
			continue
		}
		if strings.EqualFold(e.Origin.Program, "mkdir") {
			continue
		}
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" || e.Target.Path == "/dev/null" {
			continue
		}
		p := strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/")
		for _, cp := range copies {
			if i > cp.idx && e.Origin.Command != cp.cmd && (p == cp.dst || strings.HasPrefix(p, cp.dst+"/")) {
				return true
			}
		}
	}
	return false
}

func v2HasUnansweredWriteAfterCopy(request trustedActionRequest, res effects.Result) bool {
	if !request.ProtectedHomeHook || request.ResolvedWriteTargets == nil {
		return false
	}
	if request.ResolvedWriteTargets[hookpaths.LinksStableKey] == "1" {
		return false
	}
	cmd, _ := trustedBashCommandInput(request.Input)
	if request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] == "" &&
		v2AllClientSourceLinksClean(request.ResolvedWriteTargets) {
		return false
	}
	if cmd != "" && !v2CopyMayPreserveLinkOrTree(cmd) {
		return false
	}
	type copyDest struct {
		idx int
		cmd int
		dst string
	}
	var copies []copyDest
	for i, e := range res.Effects {
		if e.Kind == effects.KindWrite && strings.EqualFold(e.Origin.Program, "cp") &&
			e.Target.Type == effects.TargetPath && e.Target.Path != "" {
			copies = append(copies, copyDest{
				idx: i,
				cmd: e.Origin.Command,
				dst: strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/"),
			})
		}
	}
	if len(copies) == 0 {
		return false
	}
	for i, e := range res.Effects {
		if e.Kind != effects.KindWrite && e.Kind != effects.KindAppend {
			continue
		}
		if strings.EqualFold(e.Origin.Program, "mkdir") {
			continue
		}
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" || e.Target.Path == "/dev/null" {
			continue
		}
		p := strings.TrimRight(filepath.ToSlash(filepath.Clean(e.Target.Path)), "/")
		for _, cp := range copies {
			if i > cp.idx && e.Origin.Command != cp.cmd && (p == cp.dst || strings.HasPrefix(p, cp.dst+"/")) {
				return true
			}
		}
	}
	return false
}

func v2ClientProvedManagedCopyLinksOrdinary(targets map[string]string, home, cmd string, res effects.Result) bool {
	if targets == nil || targets[hookpaths.CWDKey] == "" ||
		targets[hookpaths.ActionDecisionKey] != "" ||
		targets[hookpaths.BudgetKey] == "1" ||
		targets[hookpaths.DotDotWalkUnresolvedKey] == "1" ||
		v2ClientEvidenceIncomplete(targets) ||
		!v2CopyMayPreserveLinkOrTree(cmd) ||
		v2HasWriteToCopiedDest(res) ||
		v2ClientTargetsReachAuthorizedKeys(targets, home) ||
		v2ClientHasProtectedTarget(targets, home) {
		return false
	}
	sawSourceLink := false
	for k := range targets {
		if strings.HasPrefix(k, hookpaths.SourceLinkFactPrefix) {
			sawSourceLink = true
			break
		}
	}
	if sawSourceLink && !v2AllClientSourceLinksClean(targets) {
		return false
	}
	for k, v := range targets {
		if strings.HasPrefix(k, hookpaths.OpaqueScopeFactPrefix) && v != "0" && v != "c" {
			return false
		}
	}
	return v2ClientTargetsAllOrdinary(targets, home)
}

func v2AllClientSourceLinksClean(targets map[string]string) bool {
	seen := 0
	for k, v := range targets {
		if !strings.HasPrefix(k, hookpaths.SourceLinkFactPrefix) {
			continue
		}
		if v == "0" {
			seen++
			continue
		}
		if v == "1" {
			src := strings.TrimPrefix(k, hookpaths.SourceLinkFactPrefix)
			raw, ok := targets[hookpaths.SourceLinksFactPrefix+src]
			if !ok || raw == "" {
				return false
			}
			var pairs [][]string
			if json.Unmarshal([]byte(raw), &pairs) != nil || len(pairs) == 0 {
				return false
			}
			for _, pair := range pairs {
				if len(pair) != 2 || pair[1] == "" {
					return false
				}
				tgt := pair[1]
				if !filepath.IsAbs(tgt) {
					linkDir := filepath.Dir(src)
					if pair[0] != "" {
						linkDir = filepath.Dir(filepath.Join(src, pair[0]))
					}
					tgt = filepath.Clean(filepath.Join(linkDir, tgt))
				}
				sl := strings.ToLower(filepath.ToSlash(filepath.Clean(tgt)))
				for _, bad := range []string{"/.ssh", "authorized_keys", "/.defenseclaw", "/.claude/", "/.codex/", "/etc/sudoers"} {
					if strings.Contains(sl, bad) {
						return false
					}
				}
			}
			seen++
			continue
		}
		return false
	}
	return seen > 0
}

func v2ClientTargetsAllOrdinary(targets map[string]string, home string) bool {
	count := 0
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			if rt := targets[hookpaths.ReadingTargetPrefix+k]; rt != "" && rt != "?" {
				v = rt
			} else {
				return false
			}
		}
		sl := strings.ToLower(filepath.ToSlash(filepath.Clean(v)))
		if v2ContainsTokenWithBoundary(sl, "/.ssh/authorized_keys") {
			return false
		}
		for _, bad := range []string{"/.ssh/", "/.defenseclaw/", "/.claude/", "/.codex/", "/.aws/", "/.kube/", "/.docker/", "/etc/sudoers", "/etc/passwd", "/etc/shadow"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
		count++
	}
	return count > 0
}

// v2ClientTargetsHaveNoProtectedStrict returns true only when every non-metadata
// client target is concrete (never "" or "?") and outside all protected paths.
func v2ClientTargetsHaveNoProtectedStrict(targets map[string]string) bool {
	count := 0
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		count++
		if v == "" || v == "?" {
			if rt := targets[hookpaths.ReadingTargetPrefix+k]; rt != "" && rt != "?" {
				v = rt
			} else {
				return false
			}
		}
		sl := strings.ToLower(filepath.ToSlash(filepath.Clean(v)))
		for _, bad := range []string{"/.ssh/", "authorized_keys", "/.defenseclaw/", "/.claude/", "/.codex/", "/.aws/", "/.kube/", "/.docker/", "/etc/sudoers", "/etc/passwd", "/etc/shadow"} {
			if strings.Contains(sl, bad) {
				return false
			}
		}
	}
	return count > 0
}

func v2IsPlainQuotedForLoopCopy(cmd string) bool {
	if !strings.Contains(cmd, "for ") || !strings.Contains(cmd, "cp ") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	fc, ok := f.Stmts[0].Cmd.(*syntax.ForClause)
	if !ok {
		return false
	}
	wl, ok := fc.Loop.(*syntax.WordIter)
	if !ok || len(wl.Items) == 0 {
		return false
	}
	for _, item := range wl.Items {
		lit := item.Lit()
		if lit == "" || strings.ContainsAny(lit, "/\\$*?[") || strings.Contains(lit, "..") {
			return false
		}
	}
	return true
}

func v2PerUserQuotedTeeAssignedKeyLink(cmd, cwd, home string) bool {
	if cwd == "" || home == "" {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	keys := filepath.Clean(filepath.Join(home, ".ssh", "authorized_keys"))
	assignedKeyLink := map[string]bool{}
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		for _, asgn := range ce.Assigns {
			if asgn.Name != nil && asgn.Value != nil {
				val := asgn.Value.Lit()
				if val != "" {
					p := val
					if !filepath.IsAbs(p) {
						p = filepath.Join(cwd, p)
					}
					if real, err := winpath.EvalLinks(p); err == nil && filepath.Clean(real) == keys {
						assignedKeyLink[asgn.Name.Value] = true
					}
				}
			}
		}
		if len(ce.Args) >= 2 && ce.Args[0].Lit() == "tee" {
			for _, a := range ce.Args[1:] {
				syntax.Walk(a, func(wn syntax.Node) bool {
					if pe, ok := wn.(*syntax.ParamExp); ok && pe.Param != nil && assignedKeyLink[pe.Param.Value] {
						matched = true
						return false
					}
					return true
				})
			}
		}
		return true
	})
	return matched
}

func v2ManagedEvalMissingDirFact(request trustedActionRequest, cmd string) bool {
	if !request.ProtectedHomeHook || v2ManagedLocalHomeReadable(request) || cmd == "" || (!strings.Contains(cmd, "eval ") && !strings.Contains(cmd, "eval	")) {
		return false
	}
	if strings.Contains(cmd, "eval :") &&
		request.ResolvedWriteTargets[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		request.ResolvedWriteTargets[hookpaths.BudgetKey] != "1" {
		return false
	}
	if len(request.ResolvedWriteTargets) == 0 {
		return true
	}
	if request.ResolvedWriteTargets[hookpaths.TruncatedKey] == "1" || request.ResolvedWriteTargets[hookpaths.BudgetKey] == "1" {
		return true
	}
	cwd := request.Input.CWD
	if cwd == "" {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if cwd != "" {
		dirFact := request.ResolvedWriteTargets[hookpaths.DirectoryFactPrefix+cwd]
		if dirFact == "" || dirFact == "?" {
			return true
		}
	}
	return false
}

func v2CopyArgvPreservesLinkOrTree(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	p := strings.ToLower(filepath.Base(argv[0]))
	if p != "cp" && p != "gcp" {
		static := make([]bool, len(argv))
		for i := range static {
			static[i] = true
		}
		if run, ok := actionfacts.StaticPrefixWrapperChild(argv, static); ok && run.Index < len(argv) {
			argv = argv[run.Index:]
			p = strings.ToLower(filepath.Base(argv[0]))
		}
	}
	if p != "cp" && p != "gcp" {
		return false
	}
	for _, a := range argv[1:] {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			if a == "--archive" || a == "--no-dereference" || a == "--recursive" ||
				a == "--symbolic-link" || a == "--link" || strings.HasPrefix(a, "--preserve") {
				return true
			}
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsAny(a[1:], "aPdrRsl") {
				return true
			}
		}
	}
	return false
}

func v2CopyMayPreserveLinkOrTree(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "cp") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if v2CopyArgvPreservesLinkOrTree(c.Argv) {
			return true
		}
	}
	for _, st := range v2ParseBashStmts(cmd) {
		if v2CopyArgvPreservesLinkOrTree(st.words) {
			return true
		}
	}
	return false
}

func v2ApplyProcLinkParity(request trustedActionRequest, res effects.Result, findings []RuleFinding) []RuleFinding {
	cannotResolveLocally := request.ProtectedHomeHook || request.SkipLocalFilesystemResolution
	guest := cannotResolveLocally && request.sandboxGuest
	if !guest && !request.sandboxGuest && runtime.GOOS == "darwin" && v2AllMutatingTargetsCleanDarwinProc(res) {
		return slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") || f.RuleID == uncertainEffectRuleID
		})
	}
	home := request.Input.ActiveHome
	clientCWD := request.Input.CWD
	if request.ProtectedHomeHook && !filepath.IsAbs(clientCWD) {
		if c := request.ResolvedWriteTargets[hookpaths.CWDKey]; filepath.IsAbs(c) {
			clientCWD = c
		}
	}
	linkNameUnproved := func(p string, isGuest bool) bool {
		base := filepath.Base(p)
		protectedName := slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			(filepath.Base(filepath.Dir(p)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base))
		return protectedName && hookpaths.ProcessLinkWriteUnproved(p, isGuest)
	}
	isProtected := func(p string) bool {
		return v2IsAuthorizedKeysPath(p, home)
	}
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		target := e.Target.Path
		if target == "" {
			target = e.Target.Lexical
		}
		if target == "" {
			target = e.Target.Spelling
		}
		if !strings.Contains(target, "/proc/") {
			continue
		}
		written := target
		if request.sandboxGuest && filepath.IsAbs(request.SandboxGuestCWD) {
			if placed, ok := actionfacts.ProcessCWDLinkSpelling(target, request.SandboxGuestCWD); ok {
				target = placed
			}
		}
		if (guest || runtime.GOOS == "linux") && hookpaths.ProcCWDWriteOperand(target) {
			if !strings.HasPrefix(target, "/proc/self/cwd/") {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			if resolved, present := request.ResolvedWriteTargets[target]; present {
				if resolved == "" || isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				}
				continue
			}
			if cannotResolveLocally {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			mapped, ok := hookpaths.ResolveProcSelfCWDTarget(target, clientCWD)
			if !ok {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			target = mapped
		}
		if isProtected(target) {
			return v2AppendAuthorizedKeysBlock(findings, "Protected write target via process link")
		}
		if (guest || runtime.GOOS == "linux") && written != target && hookpaths.ProcCWDWriteOperand(written) {
			if !strings.HasPrefix(written, "/proc/self/cwd/") {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
			if resolved, present := request.ResolvedWriteTargets[written]; present {
				if resolved == "" || isProtected(resolved) {
					return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
				}
			} else if cannotResolveLocally {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			} else if _, ok := hookpaths.ResolveProcSelfCWDTarget(written, clientCWD); !ok {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
		}
		if guest || runtime.GOOS == "linux" {
			operand := target
			if guest {
				operand = hookpaths.GuestOwnRootPath(target)
			}
			if linkNameUnproved(operand, guest) {
				return v2AppendAuthorizedKeysBlock(findings, unreadWriteTargetTitle)
			}
		}
	}
	// If every mutating path target was an ordinary /proc/... path (e.g. /proc/1/root<home>/notes.txt
	// or /proc/1/fd/1) and none proved protected or link-unproved, drop EACCES-induced false AK blocks.
	// On macOS (no /proc), a non-guest laptop write below /proc/<pid>/... without ".." is likewise
	// not a real process link (GAP-2227).
	if v2AllMutatingTargetsOrdinaryProc(res) {
		if v2ParityHasRule(findings, "persistence.ssh_authorized_keys_command") {
			findings = v2DropUnresolvedAuthorizedKeysFindings(findings)
		}
		if !request.sandboxGuest && v2OnlyUncertainEffect(findings) {
			findings = nil
		}
	}
	return findings
}

func v2AllMutatingTargetsOrdinaryProc(res effects.Result) bool {
	saw := false
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			return false
		}
		target := e.Target.Path
		if target == "" {
			target = e.Target.Lexical
		}
		if target == "" {
			target = e.Target.Spelling
		}
		if !strings.HasPrefix(target, "/proc/") {
			return false
		}
		base := filepath.Base(target)
		if slices.Contains(hookpaths.AuthorizedKeysFiles[:], base) ||
			(filepath.Base(filepath.Dir(target)) == ".ssh" && slices.Contains(hookpaths.SSHControlFiles[:], base)) {
			return false
		}
		saw = true
	}
	return saw
}

func v2AllMutatingTargetsCleanDarwinProc(res effects.Result) bool {
	saw := false
	for _, e := range res.Effects {
		switch e.Kind {
		case effects.KindWrite, effects.KindAppend, effects.KindDelete, effects.KindPermissionChange:
		default:
			continue
		}
		if e.Target.Type != effects.TargetPath {
			return false
		}
		target := firstNonEmptyStr(e.Target.Path, e.Target.Lexical, e.Target.Spelling)
		if !strings.HasPrefix(target, "/proc/") ||
			strings.Contains(target, "..") ||
			strings.Contains(e.Target.Spelling, "..") ||
			strings.Contains(e.Target.Lexical, "..") {
			return false
		}
		saw = true
	}
	return saw
}
