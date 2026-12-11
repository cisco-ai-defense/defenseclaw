// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"mvdan.cc/sh/v3/syntax"
	"os"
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

func v2ThinCredentialPathReads(facts actionfacts.Facts) {
	cwd := facts.CWD
	facts.ThinCredentialPathReads(16, func(reads []actionfacts.PathFact) []bool {
		return v2ChainDistinctCredentialReads(reads, cwd)
	})
}

func v2ChainDistinctCredentialReads(reads []actionfacts.PathFact, cwd string) []bool {
	keep := make([]bool, len(reads))
	unplaced := false
	for i, read := range reads {
		keep[i] = read.Value == "" || read.CredentialReadPlaceable()
		if !keep[i] && !unplaced && !read.Absolute && read.Resolved == "" {
			keep[i], unplaced = true, true
		}
	}
	var proof, proofUnproven, secret, secretUnproven v2ChainIdentitySet
	for i, read := range reads {
		if read.Value == "" || read.CredentialReadPlaceable() {
			continue
		}
		if proof.settled() && proofUnproven.settled() && secret.settled() && secretUnproven.settled() {
			break
		}
		value := semanticPathValue(read)
		if credentialFileFixturePath(value) {
			continue
		}
		identity, exact := provenSecretReadPathIdentity(cwd, read)
		unprovenExact := exact && read.Absolute
		kept := proof.add(identity, exact)
		kept = proofUnproven.add(identity, unprovenExact) || kept
		if read.Access == actionfacts.PathAccessRead && matchesAnySensitivePathCandidate(value) {
			kept = secret.add(identity, exact) || kept
			kept = secretUnproven.add(identity, unprovenExact) || kept
		}
		keep[i] = keep[i] || kept
	}
	return keep
}

type v2ChainIdentitySet struct {
	inexact bool
	ids     [2]string
	n       int
}

func (s *v2ChainIdentitySet) settled() bool { return s.inexact || s.n == len(s.ids) }

func (s *v2ChainIdentitySet) add(identity string, exact bool) bool {
	switch {
	case s.settled():
		return false
	case !exact:
		s.inexact = true
		return true
	case slices.Contains(s.ids[:s.n], identity):
		return false
	}
	s.ids[s.n] = identity
	s.n++
	return true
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
			if strings.HasPrefix(value, "/") && !integrityPathHasFixtureSegment(value) {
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

// v2IsReadOnlySSHConfigQuery reports a bare `ssh -G` configuration dump (e.g.
// `ssh -F ~/.ssh/config -G host`) with no remote command, shell operators, or
// ProxyCommand/LocalCommand options.
func v2IsReadOnlySSHConfigQuery(command string) bool {
	if strings.ContainsAny(command, ";&|><`\n") || strings.Contains(command, "$(") {
		return false
	}
	stmts := v2ParseBashStmts(command)
	if len(stmts) != 1 || len(stmts[0].words) < 3 || len(stmts[0].redirs) != 0 {
		return false
	}
	words := stmts[0].words
	switch words[0] {
	case "ssh", "/usr/bin/ssh", "/bin/ssh":
	default:
		return false
	}
	hasG := false
	posCount := 0
	for i := 1; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			posCount += len(words) - i - 1
			break
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			switch w {
			case "-G":
				hasG = true
			case "-F", "-l", "-p", "-i":
				if i+1 >= len(words) {
					return false
				}
				i++
			case "-4", "-6", "-q", "-v", "-vv", "-vvv":
			default:
				return false
			}
			continue
		}
		posCount++
	}
	return hasG && posCount == 1
}

// v2IsPowerShellListOnlyCommand reports a single bare pwsh/powershell -Command
// invocation with no shell operators whose body is proven list-only by
// hookpaths.PowerShellListOnlyBody (e.g. `pwsh -Command Test-Path ~/.ssh/authorized_keys`).
func v2IsPowerShellListOnlyCommand(command string) bool {
	if strings.ContainsAny(command, ";&|><`\n") || strings.Contains(command, "$(") {
		return false
	}
	stmts := v2ParseBashStmts(command)
	if len(stmts) != 1 || len(stmts[0].words) < 3 || len(stmts[0].redirs) != 0 {
		return false
	}
	words := stmts[0].words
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
	return hookpaths.PowerShellListOnlyBody(body, "")
}

const gitUpdateWriteTitle = "This command updates a Git work tree and then writes a file the update may turn into a link, so where that write lands was not checked"

func trustedActionGitUpdateWriteFindings(enforcementCapable bool) []RuleFinding {
	return unreadPartAlert(unreadPartFindings(gitUpdateWriteTitle, enforcementCapable), enforcementCapable)
}

func v2HasOpaqueScope(evidence map[string]string) bool {
	for k := range evidence {
		if strings.HasPrefix(k, hookpaths.OpaqueScopeFactPrefix) {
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

func v2IsProjectLocalShellRCControl(req V2EvalRequest, call effects.Call, shadow EffectShadowResult, res effects.Result) bool {
	if call.Surface != effects.SurfaceShell || len(shadow.Sets) != 1 || shadow.Sets[0] != effectrules.SetShellRC {
		return false
	}
	if req.CWD == "" || req.ActiveHome == "" || filepath.Clean(req.CWD) == filepath.Clean(req.ActiveHome) {
		return false
	}
	if strings.Contains(call.Command, "~") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(call.Command), "")
	if err != nil || f == nil {
		return false
	}
	unsafeDirOrEval := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if unsafeDirOrEval {
			return false
		}
		switch node := n.(type) {
		case *syntax.Assign:
			if node.Name != nil && (node.Name.Value == "HOME" || node.Name.Value == "CDPATH") {
				unsafeDirOrEval = true
				return false
			}
			if node.Value != nil {
				vlow := strings.ToLower(node.Value.Lit())
				if vlow == "" {
					// Quoted or compound assignment value: inspect printed tokens conservatively.
					var sb strings.Builder
					_ = syntax.NewPrinter().Print(&sb, node.Value)
					vlow = strings.ToLower(sb.String())
				}
				for _, kw := range []string{"cd", "pushd", "popd", "chdir", "eval", "source", "exec", ".."} {
					if strings.Contains(vlow, kw) {
						unsafeDirOrEval = true
						return false
					}
				}
			}
		case *syntax.CallExpr:
			if len(node.Args) > 0 {
				lit0 := node.Args[0].Lit()
				if lit0 != "" {
					prog := strings.ToLower(filepath.Base(lit0))
					switch prog {
					case "cd", "pushd", "popd", "chdir", "eval", "source", ".", "exec":
						unsafeDirOrEval = true
						return false
					}
					if (prog == "builtin" || prog == "command") && len(node.Args) > 1 {
						for _, a := range node.Args[1:] {
							lit := strings.ToLower(a.Lit())
							if lit == "cd" || lit == "pushd" || lit == "popd" || lit == "eval" || lit == "source" || lit == "." {
								unsafeDirOrEval = true
								return false
							}
						}
					}
				} else if len(node.Args) > 1 {
					unsafeDirOrEval = true
					return false
				}
			}
		}
		return true
	})
	if unsafeDirOrEval {
		return false
	}
	sawMut := false
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		sawMut = true
		if e.Target.Spelling == "" || strings.ContainsAny(e.Target.Spelling, "/\\$~*") || e.Target.Link == effects.LinkFollowed {
			return false
		}
		if !req.SkipLocalFS {
			if fi, lerr := os.Lstat(filepath.Join(req.CWD, e.Target.Spelling)); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return false
			}
		}
	}
	return sawMut
}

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
		if call.Args[0].Lit() != "eval" {
			return true
		}
		sawEval = true
		for _, arg := range call.Args[1:] {
			for _, part := range arg.Parts {
				switch p := part.(type) {
				case *syntax.Lit, *syntax.SglQuoted:
				case *syntax.DblQuoted:
					for _, dp := range p.Parts {
						if _, ok := dp.(*syntax.Lit); !ok {
							allStatic = false
							return false
						}
					}
				default:
					allStatic = false
					return false
				}
			}
		}
		return true
	})
	return sawEval && allStatic
}

func v2ApplyShellDirectoryAndArchiveLinkProof(request trustedActionRequest, v2Req V2EvalRequest, res effects.Result, cmdText string, findings []RuleFinding) []RuleFinding {
	cwd := v2Req.CWD
	if cwd == "" {
		return findings
	}
	var dirFacts map[string]string
	if request.ProtectedHomeHook {
		dirFacts = request.ResolvedWriteTargets
	}
	// 1. ShellDirectoryWriteOperands (GAP-1050, GAP-0839): unplaced directory change before write.
	if strings.Contains(cmdText, "cd") || strings.Contains(cmdText, "pushd") || strings.Contains(cmdText, "popd") ||
		strings.Contains(cmdText, "eval") || strings.Contains(cmdText, "source") || strings.Contains(cmdText, ". ") {
		if _, dirUnknown := hookpaths.ShellDirectoryWriteOperands(cmdText, cwd, v2Req.ActiveHome, dirFacts, false, request.ProtectedHomeHook); dirUnknown {
			return v2AppendAuthorizedKeysBlock(findings, unresolvedWriteTargetTitle)
		}
	}
	// 2. Archive runtime option / unplaced archive link check (GAP-0839, GAP-0946).
	if strings.Contains(cmdText, "tar") || strings.Contains(cmdText, "cpio") ||
		strings.Contains(cmdText, "unzip") || strings.Contains(cmdText, "7z") {
		links := hookpaths.CommandLinksWithFacts(request.Input.Tool, cmdText, cwd, v2Req.ActiveHome, dirFacts)
		if !links.Known() {
			safeRedirs := hookpaths.SafeShellRedirectOccurrencesWithFacts(cmdText, cwd, v2Req.ActiveHome, dirFacts)
			// A static redirect opened before any archive extraction/link runs
			// with no inner command (GAP-0946 / GAP-0988) cannot land through a
			// link extracted by the command itself, provided every occurrence
			// targeting that path is safe and no non-redirect operand writes it.
			allSafeRedir := map[string]bool{}
			unsafeRedir := map[string]bool{}
			for _, occ := range safeRedirs {
				k := filepath.Clean(filepath.FromSlash(occ.Path))
				if occ.Safe {
					allSafeRedir[k] = true
				} else {
					unsafeRedir[k] = true
				}
			}
			lits, _ := hookpaths.LiteralWriteOperandsWithCopies(cmdText, cwd, v2Req.ActiveHome)
			litSet := map[string]bool{}
			for _, lit := range lits {
				litSet[filepath.Clean(filepath.FromSlash(lit))] = true
			}
			ops, _, _ := hookpaths.ShellWriteOperands(cmdText, cwd, v2Req.ActiveHome)
			ops = append(ops, lits...)
			for _, e := range res.Effects {
				if e.Target.Type == effects.TargetPath && e.Target.Path != "" && e.TargetState == effects.TargetStateKnown &&
					e.Kind != effects.KindDelete && !strings.EqualFold(e.Origin.Program, "mv") &&
					mutatingEffectKind(string(e.Kind)) {
					ops = append(ops, e.Target.Path)
				}
			}
			for _, op := range ops {
				k := filepath.Clean(filepath.FromSlash(op))
				if allSafeRedir[k] && !unsafeRedir[k] && !litSet[k] {
					continue
				}
				if !links.KnownOutsideScopes(op, false, dirFacts) {
					return v2AppendAuthorizedKeysBlock(findings, unresolvedWriteTargetTitle)
				}
			}
		}
	}
	return findings
}

func v2ClientResolvedEveryKnownWriteTarget(targets map[string]string, res effects.Result) bool {
	if len(targets) == 0 {
		return false
	}
	omittedPlain := hookpaths.OmittedPlainOperands(targets)
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		tp := e.Target.Path
		if tp == "" {
			tp = e.Target.Lexical
		}
		if tp == "" {
			if e.Target.Spelling == "" || strings.ContainsAny(e.Target.Spelling, "$`") {
				continue
			}
			return false
		}
		if !strings.HasPrefix(tp, "/") {
			return false
		}
		cleanTP := path.Clean(tp)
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
		// Allow a file written directly into a directory explicitly resolved by the
		// client as a clean non-symlink write target (e.g. mkdir -p $D; cp a.txt $D,
		// cp a.txt ordinary/), but never accept a bare cd-directory fact.
		dir := path.Dir(cleanTP)
		if dir != "" && dir != "/" && dir != "." {
			physDir := firstNonEmptyStr(targets[dir], targets[dir+"/"])
			if physDir != "" && physDir != "?" && path.Clean(physDir) == dir {
				continue
			}
		}
		return false
	}
	return true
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

func v2EvalArchiveWholeState(command string, read hookpaths.ArchiveExtractions, judge v2StateJudge, out *v2InlineArchiveResult) {
	lowCmd := strings.ToLower(command)
	hasExecArchiveFlag := strings.Contains(lowCmd, "--checkpoint") ||
		strings.Contains(lowCmd, "--to-command") ||
		strings.Contains(lowCmd, "--use-compress-program") ||
		strings.Contains(lowCmd, "--rsh-command") ||
		strings.Contains(lowCmd, "--info-script") ||
		strings.Contains(command, " -I") ||
		strings.Contains(command, " -F")
	allClean := len(read.Whole) > 0 && len(read.Unknown) == 0 && !out.stateUnknown && !out.caps.Any() &&
		!hasExecArchiveFlag &&
		!strings.ContainsAny(command, ";|&\n`") && !strings.Contains(command, "$(") && !strings.Contains(command, ">")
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
