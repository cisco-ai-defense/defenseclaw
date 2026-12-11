// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"os"
	"path"
	"strings"
)

func v2CopyCommandSources(prog string, args []string) ([]string, bool) {
	var pos []string
	endOpts := false
	hasTargetDirFlag := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") && a != "-" {
			if prog == "rsync" {
				if a == "--delete" || strings.HasPrefix(a, "--delete-") || a == "--remove-source-files" {
					return nil, false
				}
				// Flags taking a separate value argument (not a source operand).
				switch a {
				case "-e", "--rsh", "-T", "--temp-dir", "-f", "--filter",
					"--exclude", "--exclude-from", "--include", "--include-from",
					"--files-from", "--compare-dest", "--copy-dest", "--link-dest",
					"--backup-dir", "--suffix", "--log-file", "--log-file-format",
					"--out-format", "--bwlimit", "--chmod", "--chown", "--usermap",
					"--groupmap", "--iconv", "--max-size", "--min-size", "--partial-dir",
					"--timeout", "--contimeout", "--address", "--port", "--sockopts",
					"--password-file", "--rsync-path", "--info", "--debug", "--block-size",
					"-B", "--modify-window", "-@", "--checksum-choice", "--compress-choice",
					"--compress-level", "--skip-compress", "--outbuf":
					i++
					continue
				}
				if strings.HasPrefix(a, "--") && strings.Contains(a, "=") {
					continue
				}
				// Short combined flags where -T/-e/-f/-B takes attached value or next arg.
				if !strings.HasPrefix(a, "--") && len(a) > 2 {
					// Attached value like -T/tmp/cache or -e'ssh' is self-contained.
					continue
				}
				continue
			}
			// cp / mv / ln flags
			if a == "--no-target-directory" {
				return nil, false
			}
			if a == "-t" || a == "--target-directory" {
				hasTargetDirFlag = true
				i++
				continue
			}
			if strings.HasPrefix(a, "--target-directory=") || strings.HasPrefix(a, "-t") && len(a) > 2 {
				hasTargetDirFlag = true
				continue
			}
			if a == "-S" || a == "--suffix" || a == "--backup" {
				if a == "-S" || a == "--suffix" {
					i++
				}
				continue
			}
			if !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'T') {
				return nil, false
			}
			continue
		}
		pos = append(pos, a)
	}
	if hasTargetDirFlag {
		if len(pos) == 0 {
			return nil, false
		}
		return pos, true
	}
	if len(pos) < 2 {
		return nil, false
	}
	return pos[:len(pos)-1], true
}

// v2LinkTargetIsNonMutating reports a KindLink fact that names the link target
// (e.g. `ln -s ~/.defenseclaw dc`), which creates a symlink elsewhere rather
// than mutating the protected path itself.
func v2LinkTargetIsNonMutating(result effects.Result, f *semanticpb.EffectFact) bool {
	return f.GetKind() == string(effects.KindLink) && effectFactIsLinkTarget(result, f)
}

// v2FindStateDeleteProof produces a known TargetState delete proof when
// `find ... -delete` on DefenseClaw state (root or protected subtree) fails
// the hardened log-cleanup check even if find carried an unknown primary
// (e.g. `find ~/.defenseclaw -frobnicate -name *.log -delete`, GAP-2075).
func v2FindStateDeleteProof(f *semanticpb.EffectFact, call effects.Call, flavor effects.Flavor) (decide.Proof, bool) {
	if f == nil || f.GetKind() != string(effects.KindDelete) || !strings.EqualFold(f.GetOrigin().GetProgram(), "find") {
		return decide.Proof{}, false
	}
	t := f.GetTarget()
	if t.GetType() != "path" || !effectrules.CanonicalAbsolute(t.GetPath(), flavor) {
		return decide.Proof{}, false
	}
	touchesState := false
	for _, m := range t.GetProtected() {
		if m.GetSet() == effectrules.SetSelfProtection &&
			(m.GetState() == "known" || m.GetReason() == "protected_dir") {
			touchesState = true
			break
		}
	}
	if !touchesState || v2FindDeletesOnlyLogCleanup(f, call) {
		return decide.Proof{}, false
	}
	return decide.Proof{Kind: decide.KindDelete, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
}

// v2NonFollowingCallLinkOp reports an operation on an exact command-created
// symlink name (`ln -s target link`, `rm link`, or plain `sed -i` without
// `--follow-symlinks`) that acts on the symlink entry itself rather than
// following through to the protected target.
func v2NonFollowingCallLinkOp(result effects.Result, f *semanticpb.EffectFact, call effects.Call) bool {
	if f == nil {
		return false
	}
	prot := f.GetTarget().GetProtected()
	if len(prot) == 0 {
		return false
	}
	sawCallLink := false
	for _, m := range prot {
		r := m.GetReason()
		if r == "call_link" {
			sawCallLink = true
			continue
		}
		if r == "wrong_dir" || r == "protected_dir" {
			continue
		}
		return false
	}
	if !sawCallLink {
		return false
	}
	tp := path.Clean(strings.ReplaceAll(f.GetTarget().GetPath(), `\`, "/"))
	if tp == "" {
		return false
	}
	isExactCreatedLink := false
	fIdx := int(f.GetIndex()) - 1
	for i, e := range result.Effects {
		if fIdx >= 0 && i >= fIdx {
			break
		}
		if e.Kind == effects.KindLink && !e.LinkTarget && e.Target.Path != "" {
			lp := path.Clean(strings.ReplaceAll(e.Target.Path, `\`, "/"))
			if strings.HasPrefix(tp, lp+"/") {
				return false
			}
			if lp == tp {
				isExactCreatedLink = true
			}
		}
	}
	if !isExactCreatedLink {
		return false
	}
	switch f.GetKind() {
	case string(effects.KindLink), string(effects.KindDelete):
		return true
	case string(effects.KindWrite):
		prog := strings.ToLower(f.GetOrigin().GetProgram())
		if (prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command) {
			return true
		}
	}
	return false
}

func v2CallIsStaticSedLiteralSub(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "sed") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if _, _, ok := actionfacts.StaticPOSIXSedInPlaceLiteralMutation(c); ok {
			return true
		}
	}
	return false
}

func v2SedHasFollowSymlinks(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "sed") {
		return false
	}
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		p := strings.ToLower(c.Program)
		if p != "sed" && p != "gsed" {
			continue
		}
		for _, arg := range c.Argv[1:] {
			if strings.HasPrefix(arg, "--fo") && strings.HasPrefix("--follow-symlinks", arg) {
				return true
			}
		}
	}
	return false
}

// v2CommandLinkInPlaceStateProof catches in-place editors (such as `perl -pi`)
// writing through a same-command symlink into DefenseClaw state (GAP-2522).
func v2CommandLinkInPlaceStateProof(result effects.Result, call effects.Call, home string, flavor effects.Flavor) (decide.Proof, bool) {
	if flavor != effects.FlavorPOSIX || home == "" || call.Command == "" {
		return decide.Proof{}, false
	}
	cleanHome := strings.TrimRight(path.Clean(home), "/")
	stateRoot := cleanHome + "/.defenseclaw"
	links := map[string]string{}
	for i := 0; i+1 < len(result.Effects); i++ {
		e1, e2 := result.Effects[i], result.Effects[i+1]
		if e1.Kind == effects.KindLink && e1.LinkTarget && e2.Kind == effects.KindLink && !e2.LinkTarget &&
			e1.Origin.Command == e2.Origin.Command && e1.Target.Path != "" && e2.Target.Path != "" {
			tgt := path.Clean(e1.Target.Path)
			if tgt == stateRoot || strings.HasPrefix(tgt, stateRoot+"/") {
				links[path.Clean(e2.Target.Path)] = tgt
			}
		}
	}
	if len(links) == 0 {
		return decide.Proof{}, false
	}
	for _, e := range result.Effects {
		if !v2IsPerlProgramName(e.Origin.Program) || e.Target.Path == "" {
			continue
		}
		if !v2PerlHasInPlaceFlagKnown(call.Command) {
			continue
		}
		ep := path.Clean(e.Target.Path)
		for linkPath, tgt := range links {
			if ep == linkPath || strings.HasPrefix(ep, linkPath+"/") {
				resolved := tgt
				if rest, ok := strings.CutPrefix(ep, linkPath+"/"); ok {
					resolved = path.Join(tgt, rest)
				}
				if resolved == stateRoot || strings.HasPrefix(resolved, stateRoot+"/") {
					return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
				}
			}
		}
	}
	return decide.Proof{}, false
}

func v2PathIsActiveState(p, home string) bool {
	if p == "" || home == "" {
		return false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/")
	cp := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	if h == "" || h == "/" {
		return false
	}
	stateRoot := h + "/.defenseclaw"
	if cp == stateRoot {
		return false
	}
	if rest, ok := strings.CutPrefix(cp, stateRoot+"/"); ok {
		return v2RelPathIsActiveState(rest)
	}
	return false
}

// v2PerlInPlaceStateProof detects `perl -i` / `perl -pi` editing an active
// DefenseClaw state file directly or through a symlinked directory/entry
// (GAP-0681, G235b).
func v2EffectsHasPerlProgram(result effects.Result) bool {
	for _, e := range result.Effects {
		if v2IsPerlProgramName(e.Origin.Program) {
			return true
		}
	}
	return false
}

func v2PerlInPlaceStateProof(
	result effects.Result,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if home == "" || flavor != effects.FlavorPOSIX || !v2EffectsHasPerlProgram(result) || !v2PerlHasInPlaceFlagKnown(call.Command) {
		return decide.Proof{}, false
	}
	var r fsres.Resolver
	if len(resolvers) > 0 {
		r = resolvers[0]
	}
	for _, e := range result.Effects {
		if !v2IsPerlProgramName(e.Origin.Program) || e.Target.Type != effects.TargetPath {
			continue
		}
		tp := e.Target.Path
		if tp == "" {
			continue
		}
		if v2PathIsActiveState(tp, home) {
			return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
		}
		if r != nil {
			if info, err := os.Lstat(tp); err != nil || info.Mode()&os.ModeSymlink == 0 {
				if got := r.Resolve(tp, flavor); !got.Unanswered && got.Physical != "" && v2PathIsActiveState(got.Physical, home) {
					return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
				}
			}
			dir := path.Dir(tp)
			if dir != "" && dir != "/" && dir != "." {
				if dgot := r.Resolve(dir, flavor); !dgot.Unanswered && dgot.Physical != "" {
					if v2PathIsActiveState(path.Join(dgot.Physical, path.Base(tp)), home) {
						return decide.Proof{Kind: decide.KindWrite, Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource}, true
					}
				}
			}
		}
	}
	return decide.Proof{}, false
}

func v2ContainsFoldASCII(s, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - 32
	}
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		b := s[i]
		if b != first && b != firstUpper {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			if c != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func v2IsPerlProgramName(name string) bool {
	low := strings.ToLower(name)
	if low == "perl" {
		return true
	}
	if !strings.HasPrefix(low, "perl5") || len(low) <= 5 {
		return false
	}
	for i := 5; i < len(low); i++ {
		c := low[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func v2PerlHasInPlaceFlag(cmd string) bool {
	if !v2ContainsFoldASCII(cmd, "perl") {
		return false
	}
	return v2PerlHasInPlaceFlagKnown(cmd)
}

func v2PerlHasInPlaceFlagKnown(cmd string) bool {
	facts := actionfacts.Analyze(actionfacts.Input{
		Tool: "shell", Command: cmd, DialectHint: actionfacts.DialectPOSIX,
	})
	for _, c := range facts.Commands {
		if !v2IsPerlProgramName(c.Program) {
			continue
		}
		for _, a := range c.Argv[1:] {
			if a == "--" || a == "-e" || a == "-E" {
				break
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 105) {
				return true
			}
		}
	}
	return false
}

// v2ParityClientResolver wraps fsres.Client for managed ProtectedHomeHook calls
// to also consult hookpaths.ReadingTargetPrefix answers (e.g. `cp $SRC out.txt`)
// and verified parent directories when the hook-client map is complete (never
// weakening truncated or headerless fail-closed behavior).
func v2IsInPlaceReplaceSymlink(
	prog, kind, reason, set string,
	call effects.Call,
	tp, home string,
	resolver fsres.Resolver,
	flavor effects.Flavor,
) bool {
	if kind != string(effects.KindWrite) || (reason != effectrules.ReasonLinkExact && reason != "link") {
		return false
	}
	if set != effectrules.SetSelfProtection || tp == "" || home == "" || flavor != effects.FlavorPOSIX {
		return false
	}
	isEditor := ((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command)) ||
		(v2IsPerlProgramName(prog) && v2PerlHasInPlaceFlagKnown(call.Command))
	if !isEditor {
		return false
	}
	if v2PathIsActiveState(tp, home) {
		return false
	}
	if v2CallIsStaticSedLiteralSub(call.Command) {
		return false
	}
	dir := path.Dir(path.Clean(tp))
	cleanHome := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	info, err := os.Lstat(tp)
	if err != nil {
		if resolver == nil {
			return false
		}
		got := resolver.Resolve(tp, flavor)
		if got.Unanswered || got.Link != effects.LinkFollowed || got.Physical == "" {
			return false
		}
		if dir != "" && dir != "/" && dir != "." {
			dgot := resolver.Resolve(dir, flavor)
			if !dgot.Unanswered && dgot.Physical != "" {
				if v2PathIsActiveState(path.Join(dgot.Physical, path.Base(path.Clean(tp))), home) {
					return false
				}
			} else if path.Clean(dir) != cleanHome {
				return false
			}
		}
		return true
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	if resolver != nil && dir != "" && dir != "/" && dir != "." {
		if dgot := resolver.Resolve(dir, flavor); !dgot.Unanswered && dgot.Physical != "" {
			if v2PathIsActiveState(path.Join(dgot.Physical, path.Base(path.Clean(tp))), home) {
				return false
			}
		}
	}
	return true
}

type v2ParityClientResolver struct {
	client             *fsres.Client
	evidence           map[string]string
	cwd                string
	omittedPlain       map[string]bool
	strict             bool
	clientClearedPlain bool
	command            string
}

type v2ManagedResolver struct {
	fsres.Resolver
	client   *fsres.Client
	evidence map[string]string
}

func (m *v2ManagedResolver) ManagedCompleteEvidence() map[string]string {
	if m == nil || m.evidence == nil {
		return nil
	}
	if m.evidence[hookpaths.CWDKey] == "" ||
		m.evidence[hookpaths.BudgetKey] == "1" ||
		m.evidence[hookpaths.DotDotWalkUnresolvedKey] == "1" {
		return nil
	}
	return m.evidence
}

func v2NewProtectedHomeResolverForRequest(request trustedActionRequest, cwd string) fsres.Resolver {
	evidence := request.ResolvedWriteTargets
	client := fsres.NewClient(evidence, cwd)
	strict := request.StrictPolicy || request.PolicyTier == decide.TierStrict
	cleared := request.statementBounded
	bashCmd, _ := trustedBashCommandInput(request.Input)
	if !cleared && len(evidence) > 0 &&
		evidence[hookpaths.TruncatedKey] == "1" &&
		evidence[hookpaths.ActionDecisionKey] != hookpaths.ProtectedTargetDecision &&
		evidence[hookpaths.UnprovenReasonKey] == "" &&
		!v2HasOpaqueScope(evidence) &&
		strings.HasPrefix(evidence[hookpaths.CWDKey], "/") {
		if bashCmd != "" && !strings.Contains(bashCmd, ">") &&
			(!strict || evidence[hookpaths.BudgetKey] != "1" || len(strings.Fields(bashCmd)) > hookpaths.MaxWriteTargets) {
			cleared = true
		}
	}
	clientCWD := evidence[hookpaths.CWDKey]
	if clientCWD == "" {
		clientCWD = cwd
	}
	return &v2ManagedResolver{
		Resolver: fsres.NewMemo(&v2ParityClientResolver{
			client:             client,
			evidence:           evidence,
			cwd:                clientCWD,
			omittedPlain:       hookpaths.OmittedPlainOperands(evidence),
			strict:             strict,
			clientClearedPlain: cleared,
			command:            bashCmd,
		}),
		client:   client,
		evidence: evidence,
	}
}

func (r *v2ParityClientResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if flavor == effects.FlavorPOSIX && path.Clean(p) == "/dev/null" {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Yes, Physical: "/dev/null"}
	}
	got := r.client.Resolve(p, flavor)
	if !got.Unanswered || r.evidence == nil || p == "" {
		return got
	}
	if v, explicit := r.evidence[p]; explicit && (v == "" || v == "?") {
		hasLinkText := v == "" && (strings.Contains(p, "..") || (!r.strict && r.command == "")) && r.evidence[hookpaths.LinkTextFactPrefix+p] != "" && r.evidence[hookpaths.LinkTextFactPrefix+p] != "?"
		canResolveLinkChild := v == "" &&
			r.evidence[hookpaths.UnprovenReasonKey] == "" &&
			r.evidence[hookpaths.ActionDecisionKey] == "" &&
			v2CommandMayCreateLink(r.command) && !strings.ContainsAny(r.command, ";&|") &&
			!v2TextMentionsSSHTarget(r.command)
		if !hasLinkText && !canResolveLinkChild && (r.evidence[hookpaths.OpaqueScopeFactPrefix+p] != "c" ||
			r.evidence[hookpaths.ReadingTargetPrefix+p] == "" ||
			r.evidence[hookpaths.ReadingTargetPrefix+p] == "?") {
			return got
		}
	}
	if r.clientClearedPlain {
		return fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, Physical: p}
	}
	if !r.strict && len(r.omittedPlain) > 0 && (r.omittedPlain[p] || r.omittedPlain[hookpaths.OperandPath(p, r.cwd)] || r.omittedPlain[path.Clean(p)]) {
		return fsres.Resolution{
			Physical:  path.Clean(p),
			Link:      effects.LinkNone,
			Exists:    fsres.No,
			IsDir:     fsres.No,
			IsSymlink: fsres.No,
		}
	}
	if rt := r.evidence[hookpaths.ReadingTargetPrefix+p]; rt != "" && rt != "?" {
		res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown}
		if path.Clean(rt) != path.Clean(p) {
			res.Link = effects.LinkFollowed
			res.Physical = rt
		} else {
			res.Physical = rt
		}
		return res
	}
	if ip := r.evidence[hookpaths.InPlaceEntryFactPrefix+p]; ip != "" && ip != "?" {
		link := effects.LinkNone
		if path.Clean(ip) != path.Clean(p) {
			link = effects.LinkFollowed
		}
		return fsres.Resolution{
			Link:      link,
			Physical:  ip,
			Exists:    fsres.Unknown,
			IsDir:     fsres.Unknown,
			IsSymlink: fsres.Unknown,
		}
	}
	cleanP := path.Clean(p)
	explicitUnknown := false
	if val, explicit := r.evidence[p]; explicit && (val == "" || val == "?") {
		explicitUnknown = true
	} else if cleanP != p {
		if val, explicit := r.evidence[cleanP]; explicit && (val == "" || val == "?") {
			explicitUnknown = true
		} else if !explicitUnknown && val != "" && r.cwd != "" && r.evidence[hookpaths.DirectoryFactPrefix+r.cwd] == r.cwd {
			link := effects.LinkNone
			if path.Clean(val) != cleanP {
				link = effects.LinkFollowed
			}
			return fsres.Resolution{
				Physical:  val,
				Link:      link,
				Exists:    fsres.Yes,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
	}
	if lt := r.evidence[hookpaths.LinkTextFactPrefix+p]; lt != "" && lt != "?" {
		target := lt
		if !strings.HasPrefix(target, "/") {
			target = path.Clean(path.Join(path.Dir(cleanP), target))
		}
		if !explicitUnknown || v2TextMentionsSSHTarget(target) || v2ParityIsSystemContentTarget(target) ||
			strings.Contains(target, "/.defenseclaw/") || strings.HasSuffix(target, "/.defenseclaw") {
			return fsres.Resolution{
				Link:      effects.LinkFollowed,
				Physical:  target,
				Exists:    fsres.No,
				IsDir:     fsres.No,
				IsSymlink: fsres.Unknown,
			}
		}
		if explicitUnknown && strings.Contains(p, "..") && strings.HasPrefix(target, "/") &&
			(target == cleanP || (!strings.Contains(target, "..") && path.Base(target) == path.Base(cleanP))) {
			return fsres.Resolution{
				Link:      effects.LinkNone,
				Physical:  target,
				Exists:    fsres.No,
				IsDir:     fsres.No,
				IsSymlink: fsres.No,
			}
		}
		if explicitUnknown && !r.strict && r.command == "" && strings.HasPrefix(target, "/") && !strings.Contains(target, "..") {
			return fsres.Resolution{
				Link:      effects.LinkFollowed,
				Physical:  target,
				Exists:    fsres.No,
				IsDir:     fsres.No,
				IsSymlink: fsres.Unknown,
			}
		}
		return got
	}
	if explicitUnknown {
		if r.evidence[hookpaths.UnprovenReasonKey] == "" &&
			r.evidence[hookpaths.ActionDecisionKey] == "" &&
			v2CommandMayCreateLink(r.command) && !strings.ContainsAny(r.command, ";&|") &&
			!v2TextMentionsSSHTarget(r.command) {
			parent := path.Dir(cleanP)
			if pv := firstNonEmptyStr(r.evidence[parent], r.evidence[parent+"/"], r.evidence[hookpaths.DirectoryFactPrefix+parent], r.evidence[hookpaths.DirectoryFactPrefix+parent+"/"]); pv != "" && pv != "?" && !v2TextMentionsSSHTarget(pv) && !strings.Contains(pv, "/.defenseclaw") {
				return fsres.Resolution{
					Link:      effects.LinkNone,
					Physical:  path.Join(pv, path.Base(cleanP)),
					Exists:    fsres.No,
					IsDir:     fsres.No,
					IsSymlink: fsres.No,
				}
			}
		}
		return got
	}
	if strings.HasPrefix(p, "/") {
		wk := hookpaths.WalkKey(p)
		if wf := r.evidence[hookpaths.WalkFactPrefix+wk]; wf != "" && wf != "?" {
			link := effects.LinkNone
			if path.Clean(wf) != cleanP {
				link = effects.LinkFollowed
			}
			return fsres.Resolution{
				Link:      link,
				Physical:  wf,
				Exists:    fsres.Unknown,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
		// Longest-prefix walk fact match for operands descending from a walked link (e.g. dclink/../.defenseclaw/hooks).
		bestPref, bestVal := "", ""
		for k, v := range r.evidence {
			if !strings.HasPrefix(k, hookpaths.WalkFactPrefix) || v == "" || v == "?" {
				continue
			}
			pref := strings.TrimPrefix(k, hookpaths.WalkFactPrefix)
			if pref == "" || len(pref) <= len(bestPref) {
				continue
			}
			if wk == pref || strings.HasPrefix(wk, pref+"/") {
				bestPref, bestVal = pref, v
			}
		}
		if bestPref != "" {
			tail := strings.TrimPrefix(wk, bestPref)
			joined := path.Clean(bestVal + tail)
			link := effects.LinkNone
			if joined != cleanP {
				link = effects.LinkFollowed
			}
			return fsres.Resolution{
				Link:      link,
				Physical:  joined,
				Exists:    fsres.Unknown,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
	}
	if physDir := firstNonEmptyStr(
		r.evidence[hookpaths.DirectoryFactPrefix+p],
		r.evidence[hookpaths.DirectoryFactPrefix+cleanP],
		r.evidence[hookpaths.DirectoryFactPrefix+cleanP+"/"],
	); physDir != "" && physDir != "?" {
		link := effects.LinkNone
		if path.Clean(physDir) != cleanP {
			link = effects.LinkFollowed
		}
		return fsres.Resolution{
			Link:      link,
			Physical:  physDir,
			Exists:    fsres.Yes,
			IsDir:     fsres.Yes,
			IsSymlink: fsres.Unknown,
		}
	}
	if rt := firstNonEmptyStr(
		r.evidence[hookpaths.ReadingTargetPrefix+p],
		r.evidence[hookpaths.ReadingTargetPrefix+cleanP],
	); rt != "" && rt != "?" {
		link := effects.LinkNone
		if path.Clean(rt) != cleanP {
			link = effects.LinkFollowed
		}
		return fsres.Resolution{
			Link:      link,
			Physical:  rt,
			Exists:    fsres.Unknown,
			IsDir:     fsres.Unknown,
			IsSymlink: fsres.Unknown,
		}
	}
	if logicalCWD := r.evidence[hookpaths.CWDKey]; logicalCWD != "" {
		cleanLogical := path.Clean(logicalCWD)
		physCWD := firstNonEmptyStr(r.evidence[hookpaths.DirectoryFactPrefix+cleanLogical], r.evidence[cleanLogical])
		if physCWD != "" && physCWD != "?" {
			cleanPhys := path.Clean(physCWD)
			if cleanPhys != cleanLogical && (cleanP == cleanPhys || strings.HasPrefix(cleanP, cleanPhys+"/")) {
				alt := cleanLogical + cleanP[len(cleanPhys):]
				if altGot := r.client.Resolve(alt, flavor); !altGot.Unanswered {
					return altGot
				}
				if altDir := r.evidence[hookpaths.DirectoryFactPrefix+alt]; altDir != "" && altDir != "?" {
					link := effects.LinkNone
					if path.Clean(altDir) != cleanP {
						link = effects.LinkFollowed
					}
					return fsres.Resolution{
						Link:      link,
						Physical:  altDir,
						Exists:    fsres.Yes,
						IsDir:     fsres.Yes,
						IsSymlink: fsres.Unknown,
					}
				}
				if altRT := firstNonEmptyStr(
					r.evidence[hookpaths.ReadingTargetPrefix+alt],
					r.evidence[hookpaths.ReadingTargetPrefix+strings.TrimRight(alt, "/")],
				); altRT != "" && altRT != "?" {
					link := effects.LinkNone
					if path.Clean(altRT) != cleanP {
						link = effects.LinkFollowed
					}
					return fsres.Resolution{
						Link:      link,
						Physical:  altRT,
						Exists:    fsres.Unknown,
						IsDir:     fsres.Unknown,
						IsSymlink: fsres.Unknown,
					}
				}
				if altVal, ok := r.evidence[alt]; ok && altVal != "" && altVal != "?" {
					link := effects.LinkNone
					if path.Clean(altVal) != cleanP {
						link = effects.LinkFollowed
					}
					return fsres.Resolution{
						Link:      link,
						Physical:  altVal,
						Exists:    fsres.Unknown,
						IsDir:     fsres.Unknown,
						IsSymlink: fsres.Unknown,
					}
				}
			}
		}
	}
	hasInPlaceUnder := false
	for ek := range r.evidence {
		if strings.HasPrefix(ek, hookpaths.InPlaceEntryFactPrefix) {
			ep := strings.TrimPrefix(ek, hookpaths.InPlaceEntryFactPrefix)
			if ep == cleanP || strings.HasPrefix(ep, cleanP+"/") {
				hasInPlaceUnder = true
				break
			}
		}
	}
	if !hasInPlaceUnder &&
		(!v2CopyMayPreserveLinkOrTree(r.command) || v2AllClientSourceLinksClean(r.evidence)) &&
		(!r.client.Incomplete() || (r.evidence[hookpaths.ActionDecisionKey] == "" && r.evidence[hookpaths.BudgetKey] != "1")) &&
		!strings.Contains(p, "..") {
		dir := path.Dir(cleanP)
		base := path.Base(cleanP)
		if dir != "" && dir != "/" && dir != "." && base != "" {
			if physDir := firstNonEmptyStr(r.evidence[dir], r.evidence[dir+"/"]); physDir != "" && physDir != "?" {
				res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.No, IsDir: fsres.No, IsSymlink: fsres.No}
				joined := path.Join(physDir, base)
				if path.Clean(physDir) != dir {
					res.Link = effects.LinkFollowed
				}
				res.Physical = joined
				return res
			}
			if !r.client.Incomplete() || (!v2HasOpaqueScope(r.evidence) && r.evidence[hookpaths.UnprovenReasonKey] == "") {
				if physDir := firstNonEmptyStr(r.evidence[hookpaths.DirectoryFactPrefix+dir], r.evidence[hookpaths.DirectoryFactPrefix+dir+"/"]); physDir != "" && physDir != "?" {
					res := fsres.Resolution{Link: effects.LinkNone, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown}
					joined := path.Join(physDir, base)
					if path.Clean(physDir) != dir {
						res.Link = effects.LinkFollowed
					}
					res.Physical = joined
					return res
				}
			}
		}
	}
	if r.evidence[hookpaths.CWDKey] != "" && r.evidence[hookpaths.ActionDecisionKey] == "" &&
		r.evidence[hookpaths.BudgetKey] != "1" && r.evidence[hookpaths.DotDotWalkUnresolvedKey] != "1" &&
		r.evidence[hookpaths.TruncatedKey] != "1" &&
		(!v2CopyMayPreserveLinkOrTree(r.command) || v2AllClientSourceLinksClean(r.evidence)) &&
		!strings.Contains(p, "..") {
		cleanP := path.Clean(p)
		unproven := r.evidence[hookpaths.UnprovenReasonKey]
		safeUnproven := unproven == "" || unproven == "dynamic-argument" || unproven == "copy-directory" || unproven == "function"
		isSafeSSHSetupCmd := (strings.Contains(r.command, "mkdir") || strings.Contains(r.command, "chmod 700")) &&
			!strings.Contains(r.command, "authorized_keys") && !strings.Contains(r.command, "-m") && !strings.Contains(r.command, "--mode") &&
			!strings.Contains(r.command, "-R") && !strings.Contains(r.command, "--recursive")
		isOrdinaryPath := (!strings.Contains(cleanP, "/.ssh/") && !strings.HasSuffix(cleanP, "/.ssh") &&
			!strings.Contains(cleanP, "/.defenseclaw/") && !strings.HasSuffix(cleanP, "/.defenseclaw")) ||
			strings.HasSuffix(cleanP, ".pub") || v2IsSSHControlFilePath(cleanP) ||
			strings.HasSuffix(cleanP, "/.ssh/known_hosts") || v2IsBenignManagedSSHCommand(r.command) ||
			(strings.HasSuffix(cleanP, "/.ssh") && isSafeSSHSetupCmd)
		singleLinkOnly := v2CommandMayCreateLink(r.command) && !strings.ContainsAny(r.command, ";&|")
		if !hasInPlaceUnder && (r.evidence[hookpaths.NoDereferenceTouchSafeKey] == "1" ||
			(safeUnproven && isOrdinaryPath && (!v2CommandMayCreateLink(r.command) || singleLinkOnly)) ||
			(strings.Contains(r.command, "$") && !strings.Contains(r.command, cleanP) &&
				!v2CommandMayCreateLink(r.command))) {
			return fsres.Resolution{
				Link:      effects.LinkNone,
				Physical:  cleanP,
				Exists:    fsres.Unknown,
				IsDir:     fsres.Unknown,
				IsSymlink: fsres.Unknown,
			}
		}
	}
	return got
}

func v2CommandMayCreateLink(cmd string) bool {
	for _, tok := range []string{"ln ", "ln	", "mklink", "symlink", "os.link", "tar ", "unzip "} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}
