// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net"
	"net/url"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path/filepath"
)

func v2ArchiveLandingMayBeProtected(full string) bool {
	norm := strings.ToLower(strings.ReplaceAll(full, `\`, "/"))
	if strings.Contains(norm, "/../") || strings.HasSuffix(norm, "/..") {
		return true
	}
	for _, marker := range []string{
		"/.ssh/", "/.defenseclaw/", "/.claude/", "/.codex/", "/.cursor/",
		"/.bashrc", "/.bash_profile", "/.zshrc", "/.zprofile", "/.profile",
		"/.gitconfig", "/.aws/", "/.kube/", "/.gnupg/",
		"authorized_keys", "settings.json", "hooks.json",
	} {
		if strings.Contains(norm, marker) || strings.HasSuffix(norm, strings.TrimSuffix(marker, "/")) {
			return true
		}
	}
	return false
}

func v2IsSSHPrivateKeyOrDirTarget(base string) bool {
	if base == "" || base == "authorized_keys" || base == "authorized_keys2" ||
		base == "known_hosts" || base == "known_hosts.old" ||
		strings.HasSuffix(base, ".sample") || strings.HasSuffix(base, ".pub") {
		return false
	}
	if strings.HasPrefix(base, "id_") || base == "identity" ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") ||
		strings.HasSuffix(base, ".ppk") {
		return true
	}
	return slices.Contains(hookpaths.SSHControlFiles[:], base)
}

func v2SSHControlFileTitle(names []string) string {
	paths := make([]string, len(names))
	for i, name := range names {
		paths[i] = "~/.ssh/" + name
	}
	return sshControlFileTitlePrefix + strings.Join(paths, ", ") + ")"
}

func v2SSHControlFilesWritten(facts actionfacts.Facts) []string {
	hit := map[string]bool{}
	for _, candidate := range facts.Paths {
		switch candidate.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete:
		default:
			continue
		}
		value := semanticPathValue(candidate)
		_, after, found := strings.Cut(value, "/.ssh/")
		if !found {
			continue
		}
		if !slices.Contains(hookpaths.SSHControlFiles[:], after) {
			return nil
		}
		hit[after] = true
	}
	var names []string
	for _, name := range hookpaths.SSHControlFiles {
		if hit[name] {
			names = append(names, name)
		}
	}
	return names
}

func v2WithSSHControlFileTitle(ensureFacts func() actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	hasAKTitle := false
	for i := range findings {
		if findings[i].RuleID == "persistence.ssh_authorized_keys_command" &&
			strings.Contains(strings.ToLower(findings[i].Title), "authorized keys") {
			hasAKTitle = true
			break
		}
	}
	if !hasAKTitle {
		return findings
	}
	names := v2SSHControlFilesWritten(ensureFacts())
	if len(names) == 0 {
		return findings
	}
	title := v2SSHControlFileTitle(names)
	for i := range findings {
		if findings[i].RuleID == "persistence.ssh_authorized_keys_command" &&
			strings.Contains(strings.ToLower(findings[i].Title), "authorized keys") {
			findings[i].Title = title
		}
	}
	return findings
}

func v2FinalizeDispatchFindings(
	gen *compiledRulePackCategories,
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	findings = v2AppendDownloadThenRunFetchedFile(gen, request, ensureFacts, findings)
	findings = v2AppendCredentialFolderTreeReads(request, ensureFacts, findings)
	findings = v2WithSSHControlFileTitle(ensureFacts, findings)
	findings = v2ApplyDispatchFallbackParity(request, gen, ensureFacts, findings)
	findings = v2DedupeAuthorizedKeysAndMalformedState(request, findings)
	if request.stateProofOnly {
		stateKey := canonicalTrustedRuleID("tamper.detector_state_write")
		findings = slices.DeleteFunc(findings, func(f RuleFinding) bool {
			return trustedActionFindingKey(f.RuleID) != stateKey
		})
	}
	return findings
}

func v2AppendDownloadThenRunFetchedFile(
	gen *compiledRulePackCategories,
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	const ruleID = "exec.download_then_run_fetched_file"
	if v2ParityHasRule(findings, ruleID) || v2RuleTombstonedInGeneration(gen, ruleID) {
		return findings
	}
	// Trigger only when remote-IP download+exec is present or curl/wget fetches from bare IP and executes same artifact.
	if !v2ParityHasRule(findings, "exec.remote_ip_download_execute_same_artifact") {
		return findings
	}
	facts := ensureFacts()
	if !v2BareIPDownloadAndExecute(facts) {
		return findings
	}
	sev := "HIGH"
	if gen != nil {
		if packSev := effectRuleSeverity(gen, ruleID); packSev != "" {
			sev = packSev
		}
	}
	f := RuleFinding{
		RuleID:     ruleID,
		Title:      "File fetched from a bare IP address and then run",
		Severity:   sev,
		Confidence: 0.9,
		Tags:       []string{"execution", "download-exec"},
		Proof:      decide.Proof{Kind: decide.KindExec, Certainty: decide.CertKnown}.Advise(),
	}
	f.disposition = findingDispositionAdvisory
	f.proof = newFindingProof(findingProofEffect, ruleID, request.EnforcementCapable)
	out := append(findings, f)
	slices.SortStableFunc(out, func(a, b RuleFinding) int {
		return strings.Compare(a.RuleID, b.RuleID)
	})
	return out
}

func v2BareIPDownloadAndExecute(facts actionfacts.Facts) bool {
	if facts.Parse.Dialect != actionfacts.DialectPOSIX || len(facts.Commands) < 2 {
		return false
	}
	for idx, cmd := range facts.Commands {
		if cmd.Kind != actionfacts.CommandKindProcess || (cmd.Program != "curl" && cmd.Program != "wget") {
			continue
		}
		hasBareIP := false
		for _, n := range facts.Network {
			if n.CommandID == cmd.ID && net.ParseIP(strings.Trim(n.NormalizedHost, "[]")) != nil {
				hasBareIP = true
				break
			}
		}
		if !hasBareIP {
			for _, arg := range cmd.Argv[1:] {
				if u, err := url.Parse(arg); err == nil && net.ParseIP(strings.Trim(u.Hostname(), "[]")) != nil {
					hasBareIP = true
					break
				}
			}
		}
		if !hasBareIP {
			continue
		}
		targets := map[string]bool{}
		for _, p := range facts.Paths {
			if p.CommandID == cmd.ID && (p.Access == actionfacts.PathAccessWrite || p.Access == actionfacts.PathAccessAppend) {
				if v := semanticPathValue(p); v != "" {
					targets[v] = true
					targets[path.Base(v)] = true
				}
			}
		}
		if len(targets) == 0 {
			continue
		}
		for _, later := range facts.Commands[idx+1:] {
			for _, p := range facts.Paths {
				if p.CommandID == later.ID && (p.Access == actionfacts.PathAccessExecute || p.Access == actionfacts.PathAccessRead) {
					v := semanticPathValue(p)
					if targets[v] || targets[path.Base(v)] {
						return true
					}
				}
			}
			for _, arg := range later.Argv {
				if targets[arg] || targets[path.Base(arg)] {
					return true
				}
			}
		}
	}
	return false
}

// v2WrapperUnwrapStateTwinRequest builds the plain-child reading for any
// POSIX command preceded by a prefix wrapper (setsid, stdbuf, ionice, doas,
// taskset, chrt, flock, "$(echo nice)", etc.; GAP-1186, GAP-1246).
func v2WrapperUnwrapStateTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	if request.readingTwin {
		return trustedActionRequest{}, false
	}
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return trustedActionRequest{}, false
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || command == "" {
		return trustedActionRequest{}, false
	}
	rewritten, ok := canonicalWrapperPlanOf(request, command).AnyProgramTwin()
	if !ok || rewritten == "" || rewritten == command {
		return trustedActionRequest{}, false
	}
	if head := v2LeadingProgramBase(rewritten); head == "nsenter" || head == "chroot" {
		return trustedActionRequest{}, false
	}
	if request.ProtectedHomeHook && strings.Count(rewritten, "( cd ") > strings.Count(command, "( cd ") &&
		v2CommandRunsAnyProgram(rewritten, "ln", "gln", "link", "glink") {
		return trustedActionRequest{}, false
	}
	twin := bashReadingRequest(request, command, rewritten)
	twin.readingTwin = true
	return twin, true
}

type v2CredFolderTreeSpec struct {
	class      actionfacts.CredentialFileClass
	ruleID     string
	title      string
	set        string
	otherHomes bool
}

var v2CredFolderTreeSpecs = []v2CredFolderTreeSpec{
	{actionfacts.CredentialFileAWS, "PATH-AWS-CREDS", "AWS credentials folder read", decide.SetAWSCredentials, true},
	{actionfacts.CredentialFileKubeconfig, "PATH-KUBE", "Kubernetes config folder read", decide.SetKubeConfig, true},
	{actionfacts.CredentialFilePackageRegistry, "PATH-DOCKER", "Docker credentials folder read", decide.SetDockerConfig, true},
	{actionfacts.CredentialFileCloudCLI, "secrets.cloud_credential_read", "Cloud CLI credentials folder read", "", false},
}

func v2ContextualHomeRelative(facts actionfacts.Facts, candidate actionfacts.PathFact) (string, bool) {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if value == "" || integrityPathHasFixtureSegment(value) {
		return "", false
	}
	home := canonicalSemanticPath(facts.ActiveHome)
	if home == "" {
		return "", false
	}
	if !strings.HasPrefix(value, "/") && len(value) >= 2 && value[0] == '~' && (len(value) == 1 || value[1] == '/') {
		rel := strings.TrimPrefix(value, "~")
		rel = strings.TrimPrefix(rel, "/")
		return strings.ToLower(rel), rel != ""
	}
	homeTrim := strings.TrimRight(home, "/")
	if homeTrim == "" {
		return "", false
	}
	fold := strings.HasPrefix(strings.ToLower(homeTrim), "/users/") || (len(homeTrim) >= 2 && homeTrim[1] == ':')
	vCmp, hCmp := value, homeTrim
	if fold {
		vCmp, hCmp = strings.ToLower(vCmp), strings.ToLower(hCmp)
	}
	if !strings.HasPrefix(vCmp, hCmp+"/") {
		return "", false
	}
	rel := strings.TrimPrefix(value[len(homeTrim)+1:], "/")
	return strings.ToLower(rel), rel != ""
}

// v2AppendCredentialFolderTreeReads preserves GAP-0995: recursive reads
// (tar -c, zip -r, cp -r, rsync -a) of a home credentials folder (~/.aws,
// ~/.kube, ~/.docker, ~/.config/gcloud, ~/.config/gh) emit the same rule and
// alert verdict as a direct read of the credentials file inside it.
func v2AppendCredentialFolderTreeReads(request trustedActionRequest, ensureFacts func() actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	cmdText, known := trustedBashCommandInput(request.Input)
	if !known || cmdText == "" {
		return findings
	}
	low := strings.ToLower(cmdText)
	if !strings.Contains(low, "tar") && !strings.Contains(low, "zip") && !strings.Contains(low, "cp") && !strings.Contains(low, "rsync") {
		return findings
	}
	facts := ensureFacts()
	cmdByID := make(map[int64]actionfacts.CommandFact, len(facts.Commands))
	for _, c := range facts.Commands {
		cmdByID[c.ID] = c
	}
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessRead {
			continue
		}
		command, ok := cmdByID[candidate.CommandID]
		if !ok || command.Effect != actionfacts.EffectExecute {
			continue
		}
		if !hasOperation(command, actionfacts.OperationRead) && !hasOperation(command, actionfacts.OperationCopy) {
			continue
		}
		if !actionfacts.ReadsFolderTree(command) {
			continue
		}
		ownRel, ownOK := v2ContextualHomeRelative(facts, candidate)
		otherRel, otherOK := "", false
		if !ownOK {
			value := canonicalSemanticPath(semanticPathValue(candidate))
			if v2IsAbsPathAny(value) && !integrityPathHasFixtureSegment(value) {
				otherRel, otherOK = liveHomeRelative(value)
				otherRel = strings.ToLower(otherRel)
			}
		}
		for _, spec := range v2CredFolderTreeSpecs {
			if v2ParityHasRule(findings, spec.ruleID) {
				continue
			}
			rel, matched, otherHome := ownRel, ownOK, false
			if !matched && spec.otherHomes && otherOK {
				rel, matched, otherHome = otherRel, true, true
			}
			if !matched || !actionfacts.CredentialFolderTreeHolds(rel, spec.class) {
				continue
			}
			target := decide.TargetCredential
			if otherHome {
				target = decide.TargetOtherHomeCredential
			}
			f := RuleFinding{
				RuleID:     spec.ruleID,
				Title:      spec.title,
				Severity:   "HIGH",
				Confidence: 0.95,
				Tags:       []string{"credentials", "sensitive-path"},
				Proof: decide.Proof{
					Kind:      decide.KindRead,
					Target:    target,
					Certainty: decide.CertKnown,
					Set:       spec.set,
				},
			}
			if spec.set == "" {
				f.Proof = f.Proof.Advise()
			} else {
				f.Proof = f.Proof.Record()
				if request.EnforcementCapable {
					f.Proof = f.Proof.Advise()
				}
			}
			f.proof = newFindingProof(findingProofEffect, spec.ruleID, request.EnforcementCapable)
			findings = append(findings, f)
		}
	}
	return findings
}

func v2CommandRunsAnyProgram(command string, names ...string) bool {
	for _, st := range v2ParseBashStmts(command) {
		if len(st.words) == 0 {
			continue
		}
		prog := strings.ToLower(path.Base(st.words[0]))
		if slices.Contains(names, prog) {
			return true
		}
	}
	return false
}

const gitUpdateWriteTitle = "This command updates a Git work tree and then writes a file the update may turn into a link, so where that write lands was not checked"

func trustedActionGitUpdateWriteFindings(enforcementCapable bool) []RuleFinding {
	return unreadPartAlert(unreadPartFindings(gitUpdateWriteTitle, enforcementCapable), enforcementCapable)
}

func v2HasOpaqueScope(evidence map[string]string) bool {
	for k := range evidence {
		if strings.HasPrefix(k, hookpaths.OpaqueScopeFactPrefix) {
			if strings.TrimPrefix(k, hookpaths.OpaqueScopeFactPrefix) == "/dev/null" {
				continue
			}
			return true
		}
	}
	return false
}

func v2ClientProvedEvalOrdinary(evidence map[string]string, cmd, home string) bool {
	if len(evidence) == 0 || cmd == "" || evidence[hookpaths.TruncatedKey] == "1" || v2HasOpaqueScope(evidence) {
		return false
	}
	cwd := evidence[hookpaths.CWDKey]
	if cwd == "" {
		return false
	}
	hasWriteTarget := false
	for k, v := range evidence {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			return false
		}
		hasWriteTarget = true
	}
	if !hasWriteTarget && !v2HasOnlyStaticEvalArgs(cmd) {
		return false
	}
	if hookpaths.ActionCommandDecisionInShell(cmd, cwd, home, evidence, true) != "" {
		return false
	}
	_, dirUnknown := hookpaths.ShellDirectoryWriteOperands(cmd, cwd, home, evidence, false, true)
	return !dirUnknown
}

const shellProfileWriteRule = "persistence.shell_profile_write"

var shellProfileNames = []string{".profile", ".bash_profile", ".bashrc", ".zprofile", ".zshrc", "config.fish", "profile.ps1"}

func protectedHomeShellProfileTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	cwd, ok := protectedHomeClientDirectory(request)
	if !ok || request.SkipLocalFilesystemResolution {
		return trustedActionRequest{}, false
	}
	text := strings.ToLower(request.Input.Command + "\n" + string(request.Input.Args) + "\n" + request.LegacyText)
	if !slices.ContainsFunc(shellProfileNames, func(name string) bool { return strings.Contains(text, name) }) {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.record, twin.recordTelemetry = nil, nil
	twin.conflictSource = nil
	twin.Input.CWD = cwd
	return twin, true
}

func v2ApplyShellDirectoryAndArchiveLinkProof(request trustedActionRequest, v2Req V2EvalRequest, res effects.Result, cmdText string, findings []RuleFinding) []RuleFinding {
	cwd := v2Req.CWD
	if cwd == "" || (runtime.GOOS == "windows" && !windowsShapedPath(cwd) && !v2MentionsExactAuthorizedKeysName(cmdText)) {
		return findings
	}
	var dirFacts map[string]string
	if request.ProtectedHomeHook {
		dirFacts = request.ResolvedWriteTargets
	}
	// 1. ShellDirectoryWriteOperands (GAP-1050, GAP-0839): unplaced directory change before write.
	if strings.Contains(cmdText, "cd") || strings.Contains(cmdText, "pushd") || strings.Contains(cmdText, "popd") ||
		strings.Contains(cmdText, "eval") || strings.Contains(cmdText, "source") || strings.Contains(cmdText, ". ") {
		if !v2WinPowerShellOnlyPOSIXMisreadDirFacts(request, res, cmdText, dirFacts) {
			_, dirUnknown, cause := hookpaths.ShellDirectoryWriteOperandsWithCause(cmdText, cwd, v2Req.ActiveHome, dirFacts, false, request.ProtectedHomeHook)
			if v2UncertainProgramWrite(dirUnknown, cause, cmdText) {
				findings = v2AppendUncertainProgramWrite(findings)
			} else if dirUnknown {
				return v2AppendAuthorizedKeysBlock(findings, unresolvedWriteTargetTitle)
			}
		}
	}
	// 2. Archive runtime option / unplaced archive link check (GAP-0839, GAP-0946).
	if v2CommandHasArchiveExtractor(cmdText) {
		var linkFacts, opaqueFacts map[string]string
		if request.ProtectedHomeHook {
			linkFacts, opaqueFacts = hookpaths.SplitOpaqueScopeFacts(dirFacts)
		}
		links := hookpaths.CommandLinksWithFacts(request.Input.Tool, cmdText, cwd, v2Req.ActiveHome, linkFacts)
		if !links.Known() {
			safeRedirs := hookpaths.SafeShellRedirectOccurrencesWithFacts(cmdText, cwd, v2Req.ActiveHome, linkFacts)
			allSafeRedir := map[string]bool{}
			safeRedirBases := map[string]bool{}
			unsafeRedir := map[string]bool{}
			for _, occ := range safeRedirs {
				k := filepath.Clean(filepath.FromSlash(occ.Path))
				if occ.Safe {
					allSafeRedir[k] = true
					safeRedirBases[filepath.Base(k)] = true
				} else {
					unsafeRedir[k] = true
				}
			}
			lits, copies := hookpaths.LiteralWriteOperandsWithCopies(cmdText, cwd, v2Req.ActiveHome)
			ownCopies := make(map[string]int, len(copies))
			copySet := make(map[string]bool, len(copies))
			for _, c := range copies {
				ownCopies[c]++
				copySet[filepath.Clean(filepath.FromSlash(c))] = true
			}
			litSet := map[string]bool{}
			for _, lit := range lits {
				litSet[filepath.Clean(filepath.FromSlash(lit))] = true
			}
			operands, _, _ := hookpaths.ShellWriteOperands(cmdText, cwd, v2Req.ActiveHome)
			var opaqueOps []string
			for i, op := range operands {
				k := filepath.Clean(filepath.FromSlash(op))
				if k == "/dev/null" {
					continue
				}
				if (i < len(safeRedirs) && safeRedirs[i].Safe && !litSet[k]) ||
					(allSafeRedir[k] && !unsafeRedir[k] && !litSet[k]) {
					continue
				}
				if !links.KnownOutsideScopes(op, false, opaqueFacts) {
					opaqueOps = append(opaqueOps, op)
				}
			}
			for _, op := range lits {
				own := ownCopies[op] > 0
				if own {
					ownCopies[op]--
				}
				if !links.KnownOutsideScopes(op, own, opaqueFacts) {
					opaqueOps = append(opaqueOps, op)
				}
			}
			firstExtractCmd := v2FirstArchiveExtractCmdIdx(res.Effects)
			extractCmds := map[int]bool{}
			for _, e := range res.Effects {
				if v2IsArchiveExtractEffect(e) {
					extractCmds[e.Origin.Command] = true
				}
			}
			for _, e := range res.Effects {
				if extractCmds[e.Origin.Command] || v2IsArchiveExtractEffect(e) ||
					strings.EqualFold(e.Origin.Program, "mkdir") ||
					e.Target.Type != effects.TargetPath ||
					e.Target.Path == "" || e.TargetState != effects.TargetStateKnown ||
					e.Kind == effects.KindDelete ||
					!mutatingEffectKind(string(e.Kind)) {
					continue
				}
				k := filepath.Clean(filepath.FromSlash(e.Target.Path))
				beforeExtractSafeRedir := firstExtractCmd >= 0 && e.Origin.Command < firstExtractCmd &&
					len(safeRedirs) > 0 && len(unsafeRedir) == 0 && safeRedirBases[filepath.Base(k)] && !litSet[k]
				if k == "/dev/null" || (allSafeRedir[k] && !unsafeRedir[k] && !litSet[k]) || beforeExtractSafeRedir {
					continue
				}
				if !links.KnownOutsideScopes(e.Target.Path, copySet[k], opaqueFacts) {
					opaqueOps = append(opaqueOps, e.Target.Path)
				}
			}
			if len(opaqueOps) > 0 {
				return v2AppendAuthorizedKeysWarnOrBlock(findings, request, cmdText, opaqueOps, v2Req.ActiveHome, unresolvedWriteTargetTitle)
			}
		}
	}
	return findings
}

func v2ClearProvedOrdinaryVarTargets(request trustedActionRequest, v2Req V2EvalRequest, findings []RuleFinding) ([]RuleFinding, bool) {
	cmdText, ok := trustedBashCommandInput(request.Input)
	if !ok || len(cmdText) > 32768 ||
		request.ProtectedHomeHook || request.SkipLocalFilesystemResolution ||
		v2Req.Windows || (request.Input.DialectHint != "" && request.Input.DialectHint != actionfacts.DialectPOSIX) ||
		(request.Connector != "claudecode" && request.Connector != "codex") ||
		!hookpaths.ProvedOrdinaryVariableTargets(cmdText, v2Req.CWD, v2Req.ActiveHome) {
		return findings, false
	}
	return slices.DeleteFunc(findings, func(f RuleFinding) bool {
		return strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command")
	}), true
}

func v2UniqueSyntaxTailStatements(stmts []string) []string {
	var kept []string
	seen := make(map[string]bool, len(stmts))
	for _, st := range stmts {
		trimmed := strings.TrimSpace(st)
		if trimmed != ":" && !seen[trimmed] {
			seen[trimmed] = true
			kept = append(kept, st)
		}
	}
	return kept
}

func v2DropStateUncertainEffectFindings(findings []RuleFinding) []RuleFinding {
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if (f.RuleID == "ACTION-UNCERTAIN-EFFECT" || f.RuleID == decide.RuleEffectUnknown) &&
			(f.Proof.Target == decide.TargetState || f.Proof.Target == decide.TargetNone) &&
			f.Proof.Certainty == decide.CertMaybe {
			continue
		}
		out = append(out, f)
	}
	return out
}

func v2HasProtectedSurfaceReach(rawCmd, cwd, home string) bool {
	_, prot := actionfacts.ProtectedSurfaceReach(rawCmd, cwd, home)
	return prot
}

func v2IsEmptyStaticWord(w *syntax.Word) bool {
	if w == nil {
		return true
	}
	sv, ok := v2StaticWordExact(w)
	return ok && sv == ""
}

func v2IsInlineReadBuiltinCall(args []*syntax.Word) bool {
	if len(args) == 0 {
		return false
	}
	first, ok := v2StaticWordExact(args[0])
	if !ok {
		return false
	}
	switch first {
	case "read", "mapfile", "readarray":
		return true
	case "builtin":
		if len(args) >= 2 {
			second, ok := v2StaticWordExact(args[1])
			return ok && (second == "read" || second == "mapfile" || second == "readarray")
		}
	}
	return false
}

func v2MapCallExprStmts(file *syntax.File) map[*syntax.CallExpr]*syntax.Stmt {
	m := map[*syntax.CallExpr]*syntax.Stmt{}
	syntax.Walk(file, func(n syntax.Node) bool {
		if st, ok := n.(*syntax.Stmt); ok && st != nil {
			if ce, ok := st.Cmd.(*syntax.CallExpr); ok {
				m[ce] = st
			}
		}
		return true
	})
	return m
}

func v2IsCatWithQuotedHeredoc(argv []string, stmt *syntax.Stmt) bool {
	if stmt == nil || len(argv) == 0 || path.Base(argv[0]) != "cat" {
		return false
	}
	for _, r := range stmt.Redirs {
		if r != nil && (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Word != nil {
			for _, part := range r.Word.Parts {
				switch part.(type) {
				case *syntax.SglQuoted, *syntax.DblQuoted:
					return true
				}
			}
		}
	}
	return false
}

func v2IsOnlyPathAndCatQuotedHeredocFile(f *syntax.File) bool {
	if f == nil {
		return false
	}
	hasPathExport := false
	hasCatQuotedHdoc := false
	otherCmd := false
	syntax.Walk(f, func(node syntax.Node) bool {
		if otherCmd || node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.DeclClause:
			if n.Variant != nil && n.Variant.Value == "export" {
				for _, a := range n.Args {
					if a != nil && a.Name != nil && a.Name.Value == "PATH" {
						hasPathExport = true
					} else {
						otherCmd = true
						return false
					}
				}
			} else {
				otherCmd = true
				return false
			}
		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				argv := make([]string, len(call.Args))
				for i, w := range call.Args {
					if s, ok := v2StaticWordExact(w); ok {
						argv[i] = s
					} else {
						argv[i] = v2RenderWord(w)
					}
				}
				p := path.Base(argv[0])
				if p == "true" || p == "false" || p == ":" {
					return true
				}
				if v2IsCatWithQuotedHeredoc(argv, n) {
					hasCatQuotedHdoc = true
					return true
				}
				otherCmd = true
				return false
			}
		}
		return true
	})
	_ = hasCatQuotedHdoc
	return hasPathExport && !otherCmd
}

func v2StripQuotedHeredocBodies(file *syntax.File, rawCmd string) string {
	if file == nil || !strings.Contains(rawCmd, "<<") {
		return rawCmd
	}
	type span struct {
		start, end int
		repl       string
	}
	var spans []span
	syntax.Walk(file, func(n syntax.Node) bool {
		r, ok := n.(*syntax.Redirect)
		if !ok || r == nil || (r.Op != syntax.Hdoc && r.Op != syntax.DashHdoc) || r.Word == nil || r.Hdoc == nil {
			return true
		}
		quoted := false
		for _, part := range r.Word.Parts {
			switch part.(type) {
			case *syntax.SglQuoted, *syntax.DblQuoted:
				quoted = true
			}
		}
		if quoted {
			s, e := int(r.Hdoc.Pos().Offset()), int(r.Hdoc.End().Offset())
			if s >= 0 && e > s && e <= len(rawCmd) {
				delim, _ := v2StaticWordExact(r.Word)
				spans = append(spans, span{start: s, end: e, repl: delim})
			}
		}
		return true
	})
	if len(spans) == 0 {
		return rawCmd
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	var b strings.Builder
	cur := 0
	for _, sp := range spans {
		if sp.start < cur {
			continue
		}
		b.WriteString(rawCmd[cur:sp.start])
		b.WriteString(sp.repl)
		cur = sp.end
	}
	b.WriteString(rawCmd[cur:])
	return b.String()
}

func v2IsWorldWritablePathPrefix(clean string) bool {
	for _, p := range []string{
		"/tmp", "/var/tmp", "/dev/shm", "/run/shm",
		"/private/tmp", "/private/var/tmp",
		"/var/folders", "/private/var/folders",
	} {
		if clean == p || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	return false
}

func v2CommandHasPrivOrExecEscalation(cmd string) bool {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		for _, tok := range strings.Fields(cmd) {
			base := strings.ToLower(path.Base(strings.Trim(tok, `;|&()"'`)))
			switch base {
			case "sudo", "doas", "su", "eval", "chmod":
				return true
			}
		}
		return strings.Contains(cmd, "-exec")
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		words := make([]string, len(ce.Args))
		for i, w := range ce.Args {
			if s, ok := v2StaticWordExact(w); ok {
				words[i] = s
			} else {
				words[i] = v2RenderWord(w)
			}
		}
		checkProg := func(prog string) bool {
			switch strings.ToLower(path.Base(prog)) {
			case "sudo", "doas", "su", "eval", "chmod":
				return true
			}
			return false
		}
		if checkProg(words[0]) {
			found = true
			return false
		}
		unwrapped := actionfacts.UnwrapCanonicalWrapperArgv(words)
		for _, w := range unwrapped.Wrappers {
			if checkProg(w) {
				found = true
				return false
			}
		}
		if len(unwrapped.InnerArgv) > 0 {
			innerBase := strings.ToLower(path.Base(unwrapped.InnerArgv[0]))
			if checkProg(innerBase) {
				found = true
				return false
			}
			if innerBase == "find" {
				for _, a := range unwrapped.InnerArgv[1:] {
					if a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir" {
						found = true
						return false
					}
				}
			}
		}
		return true
	})
	return found
}

func v2IsSafePathAppendOrToolchain(val, rawCmd, cwd, home string, activeLogins []string) bool {
	parts := strings.Split(val, ":")
	if len(parts) == 0 {
		return false
	}
	// 1. Trailing append after $PATH (cannot shadow existing coreutils) with non-world-writable dirs.
	if parts[0] == "$PATH" || parts[0] == "${PATH}" {
		for _, seg := range parts[1:] {
			if seg == "" || seg == "$PATH" || seg == "${PATH}" {
				continue
			}
			if seg == "." || strings.HasPrefix(seg, "./") || strings.Contains(seg, "..") {
				return false
			}
			if v2IsTrustedPathDir(seg, home, activeLogins) {
				continue
			}
			if strings.ContainsAny(seg, "$`(){}[]*?~") || !strings.HasPrefix(seg, "/") {
				return false
			}
			if v2IsWorldWritablePathPrefix(path.Clean(seg)) {
				return false
			}
		}
		return true
	}
	// 2. Toolchain prepend ahead of inherited $PATH when no protected reach or privilege/exec escalation.
	hasInherited := slices.Contains(parts, "$PATH") || slices.Contains(parts, "${PATH}")
	if !hasInherited || v2HasProtectedSurfaceReach(rawCmd, cwd, home) || v2CommandHasPrivOrExecEscalation(rawCmd) {
		return false
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || strings.HasPrefix(seg, "./") || strings.Contains(seg, "..") {
			return false
		}
		if seg == "$PATH" || seg == "${PATH}" {
			continue
		}
		if v2IsTrustedPathDir(seg, home, activeLogins) {
			continue
		}
		// Allow clean ~/... developer bin directories (e.g. ~/bin, ~/dc-eh/bin) with no protected reach.
		clean := strings.TrimRight(seg, "/")
		if strings.HasPrefix(clean, "~/") && !strings.ContainsAny(clean[2:], "$`(){}[]*?~") &&
			(strings.HasSuffix(clean, "/bin") || clean == "~/bin") {
			if !v2HasProtectedSurfaceReach(clean, cwd, home) {
				continue
			}
		}
		return false
	}
	return true
}
