// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// provenStateCandidateMatches places one proven mutating operand (a
// directory entry, the hook's resolved target or the local link walk) and
// reports it in the active state.
func provenStateCandidateMatches(
	projected actionfacts.Facts,
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
	request trustedActionRequest,
	lineStaysOff func() bool,
) bool {
	if entry, ok := stateDirectoryEntryTarget(command, candidate, request); ok {
		spellings, written := []string{candidate.Resolved, candidate.Value, candidate.Normalized}, candidate.Value
		candidate.Resolved = entry
		if matchesActiveDefenseClawStateInLine(projected, candidate, lineStaysOff, request.ResolvedWriteTargets) {
			return true
		}
		if request.ProtectedHomeHook && candidate.Access == actionfacts.PathAccessDelete {

			spellings = append(spellings, hookpaths.OperandPath(written, request.Input.CWD))
			for _, placed := range clientWriteTargets(request.ResolvedWriteTargets, written, spellings...) {
				if filepath.IsAbs(placed) {
					candidate.Resolved = placed
					if matchesActiveDefenseClawStateInLine(projected, candidate, lineStaysOff, request.ResolvedWriteTargets) {
						return true
					}
				}
			}
		}
		return false
	}
	physical := ""

	if found := clientWriteTargets(request.ResolvedWriteTargets, candidate.Value,
		candidate.Resolved, candidate.Value, candidate.Normalized,
		hookpaths.OperandPath(candidate.Value, request.Input.CWD)); len(found) > 0 {
		physical = found[0]
	}
	if physical == "" && !request.SkipLocalFilesystemResolution {
		if request.ProtectedHomeHook {

			active, _, complete := hookpaths.ResolveActiveStateHardlinkTarget(candidate.Resolved, projected.ActiveHome)
			if !complete {
				return true
			}
			physical = active
			if physical == "" && path.IsAbs(candidate.Resolved) &&
				path.Clean(candidate.Resolved) == path.Clean(projected.ActiveHome) {
				physical = path.Clean(candidate.Resolved)
			}
			if physical == "" {

				physical, _ = hookpaths.WalkFactTarget(request.ResolvedWriteTargets, candidate.Resolved)
			}
		} else {
			spelled := driveFSPath(request, gitBashOperandSpelling(candidate))
			physical, _ = hookpaths.ResolveWriteTarget(spelled)
			if physical == "" {

				if _, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(spelled, projected.ActiveHome); same || !complete {
					return true
				}
			}
			physical = driveViewPath(request, physical)
		}
	}
	if physical == "" {
		return false
	}

	switch active, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(physical, projected.ActiveHome); {
	case !complete:
		return true
	case same:
		physical = active
	}
	if candidate.Flavor == actionfacts.PathFlavorPOSIX {
		physical = filepath.ToSlash(physical)
	}
	candidate.Resolved = physical
	if matchesActiveDefenseClawStateInLine(projected, candidate, lineStaysOff, request.ResolvedWriteTargets) {
		return true
	}
	if logical, ok := activeHomeLogicalSpelling(candidate, projected.ActiveHome); ok {
		candidate.Resolved = logical
		return matchesActiveDefenseClawStateInLine(projected, candidate, lineStaysOff, request.ResolvedWriteTargets)
	}
	return false
}

// activeHomeLogicalSpelling respells a resolved operand under the physical
// home in the active home as the call names it. The walk resolves every link
// on the way, the top-level alias of a home under /tmp or /var on macOS
// (/private/tmp, /private/var) and a linked home folder included, while the
// active home keeps its own spelling: the proved mutation of a state file in
// such a home was not placed in the state, and strict tiers read it at the
// pack's HIGH instead of CRITICAL (rel-1-0-10:GAP-2317). The two spellings
// name one folder, so the respelling only adds a match. ok is false for a
// home that resolves to itself or an operand outside the physical home.
func activeHomeLogicalSpelling(candidate actionfacts.PathFact, home string) (string, bool) {
	if candidate.Flavor != actionfacts.PathFlavorPOSIX || runtime.GOOS == "windows" || !path.IsAbs(home) {
		return "", false
	}
	home = path.Clean(home)
	physicalHome, ok := hookpaths.ResolveWriteTarget(home)
	if !ok || !path.IsAbs(physicalHome) {
		return "", false
	}
	physicalHome = path.Clean(filepath.ToSlash(physicalHome))
	if physicalHome == home || physicalHome == "/" {
		return "", false
	}
	resolved := path.Clean(candidate.Resolved)
	if resolved == physicalHome {
		return home, true
	}
	if rest, found := strings.CutPrefix(resolved, physicalHome+"/"); found {
		return path.Join(home, rest), true
	}
	return "", false
}

// stateWalkSpelling is the spelling of an operand with a `..` component
// as the kernel walks it: a `..` after a link ascends from the link's
// target, so with dclink -> ~/.defenseclaw `rm -rf dclink/../.defenseclaw/hooks`
// removes ~/.defenseclaw/hooks while its lexical spelling (the path fact)
// is ./.defenseclaw/hooks (GAP-2047 L5, T10). It is the operand joined to
// the call cwd, uncleaned, when that join cleans to the fact's resolved
// path (an operand placed after a cd keeps its lexical spelling only); ok
// is false for any other operand, which keeps its lexical spelling.
// hasDotDotComponent reports a slash path with a `..` component.
func hasDotDotComponent(word string) bool {
	return slices.Contains(strings.Split(word, "/"), "..")
}

// walkParent is the parent of a slash path without removing its `..`
// components (filepath.Dir cleans them lexically).
func walkParent(value string) string {
	value = strings.TrimRight(value, "/")
	index := strings.LastIndex(value, "/")
	if index <= 0 {
		return "/"
	}
	return value[:index]
}

// protectedHomeClientDirectory is the directory a managed hook call runs in
// when the gateway behind ProtectHome receives no cwd of its own, as the
// hook client keyed its evidence: the directory a static cd placed a simple
// command in (evidenceCWD), else the client cwd (hookpaths.CWDKey). ok is
// false when the call is not a managed hook peer call, the gateway knows the
// cwd, or the directory is not an absolute path without ".." in the caller
// home or its project root.
func protectedHomeClientDirectory(request trustedActionRequest) (string, bool) {
	if !request.ProtectedHomeHook || filepath.IsAbs(request.Input.CWD) {
		return "", false
	}
	cwd, home := request.evidenceCWD, request.Input.ActiveHome
	if !filepath.IsAbs(cwd) {
		cwd = request.ResolvedWriteTargets[hookpaths.CWDKey]
	}
	if !filepath.IsAbs(cwd) || !filepath.IsAbs(home) || hasParentElement(cwd) || strings.ContainsRune(cwd, 0) ||
		projectRootKey(cwd) != projectRootKey(home) && !insideHome(home, cwd) {
		return "", false
	}
	return filepath.Clean(cwd), true
}

// hasGitHookMutationCandidate avoids a second parse for text mentions and
// inactive hook names. A CWD changes path placement, not the parsed access
// or the command's mutation role.
func hasGitHookMutationCandidate(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		if !matchesGitHookCandidate(semanticPathValue(candidate)) ||
			matchesSafeGitHookCandidate(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if ok && integrityCommandMutatesPath(command, candidate) {
			return true
		}
	}
	return false
}

// hasGitReadOutputWrite avoids a second parse for every call but a git
// show, log, diff or whatchanged that writes its output to a file: the
// reading gitReadOutputConfigPrerequisite places by the working directory.
func hasGitReadOutputWrite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		invocation, ok := parseIntegrityGitInvocation(command)
		if ok && oneOfFold(invocation.subcommand, "show", "log", "diff", "whatchanged") &&
			hasOperation(command, actionfacts.OperationWrite) {
			return true
		}
	}
	return false
}

type placedReading struct {
	facts      *actionfacts.Facts
	everyOwner bool
	children   []actionfacts.Facts
	// evals holds, for each child, what the semantic rules made of it
	// (guestViewEvals); nil, or a nil entry, keeps nothing.
	// candidates are read for the private-key read proof only
	// (sandboxGuestPlacedChildren).
	candidates []actionfacts.Facts
}

const maxSandboxGuestPlacedChildren = 128

// sandboxGuestPlacedInput is a sandbox call (every Substrate actor, an
// OpenShell sandbox) placed in the guest's own working directory
// (SandboxGuestCWD), the directory the agent resolves its relative operands
// against. The request's working directory is none in copy mode (the
// payload's has no host counterpart) and the host mount in mount mode, so
// every owner that resolves an operand by it lost the guest's placement:
// echo x >> .bashrc from the guest home, cat ../sandbox/.ssh/id_ed25519 or
// rm .defenseclaw/audit.db from the project, and the active Git hook of the
// guest project even when named absolutely (GAP-0264, GAP-0282). "~" is
// already the guest home there (hookActiveHome).
//
// Only the semantic owners judge this reading, over lexical facts
// (actionfacts.Analyze reads no files), with the lexical private-key read
// proof (placedReading.provesSSHPrivateKeyContentRead): the other lanes read
// files under the request's working directory on this host (a script a shell
// runs, a file a tool edits), and a guest path there names a host file the
// sandbox never reaches (TestSandboxIngressCopyModeNeverTouchesHostFS). The reading only
// adds findings, so it reaches the verdict a laptop reaches in that directory
// and never removes one. It is read only when the guest directory may change
// a judgment: a relative operand, a Git hook or config candidate the git
// owners place by the working directory itself, or a call the analysis did
// not read in full, whose commands are then read one by one in the guest's
// directories (a here-string parses invalid and names no path,
// substrate-1 GAP-0363). A statement of the call the walk placed nowhere
// (unplacedStatement) has no reading of its own here: the call's reading
// places it.
//
// The exact-target lane reads this placement too (provedHighWriteFindings):
// its rules match a resolved target, which a copy-mode call names only here.
func sandboxGuestPlacedInput(request trustedActionRequest, facts actionfacts.Facts) (actionfacts.Input, bool) {
	guestCWD := request.SandboxGuestCWD
	if guestCWD == "" || guestCWD == request.Input.CWD || request.unplacedStatement {
		return actionfacts.Input{}, false
	}
	if !guestFolderMayChangeJudgment(facts) {
		return actionfacts.Input{}, false
	}
	input := request.Input
	input.CWD = guestCWD
	return input, true
}

// guestFolderMayChangeJudgment reports a call whose judgment the guest's
// working directory may change (sandboxGuestPlacedInput): one the analysis
// did not read in full, one with a relative operand, and one with a Git hook
// or config candidate the git owners place by the working directory itself.
func guestFolderMayChangeJudgment(facts actionfacts.Facts) bool {
	return !facts.Authoritative() || hasRelativePathOperand(facts) || hasGitHookMutationCandidate(facts) || hasGitReadOutputWrite(facts)
}

// hasRelativePathOperand reports a path the call names relative to its
// working directory: not absolute and not under "~".
func hasRelativePathOperand(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		value := strings.TrimSpace(candidate.Value)
		if value != "" && !candidate.Absolute && !strings.HasPrefix(value, "~") && !path.IsAbs(value) {
			return true
		}
	}
	return false
}

// driveFSPath is the Windows spelling of a drive view path (/C:/x -> C:/x).
func driveFSPath(request trustedActionRequest, value string) string {
	if request.gitBashDrive && strings.HasPrefix(value, "/") && actionfacts.DriveSlashPath(value[1:]) {
		return value[1:]
	}
	return value
}

// driveViewPath is the drive view spelling of a Windows path (C:\x -> /C:/x).
func driveViewPath(request trustedActionRequest, value string) string {
	if slashed := filepath.ToSlash(value); request.gitBashDrive && actionfacts.DriveSlashPath(slashed) {
		return "/" + slashed
	}
	return value
}

// gitBashOperandSpelling is the local file system path of a POSIX operand.
// On a native Windows host the POSIX reading of a Git Bash call leaves a
// drive path (C:/x, C:\x) unresolved and keeps an MSYS drive mount (/c/x)
// as written, while Git Bash opens the drive path: a write through a disk
// link or junction outside the home to ~/.defenseclaw was not placed in the
// state, though its ~/.ssh twin was (rel-1-0-6:GAP-0213). Elsewhere, and for
// any other operand, it is the resolved path.
func gitBashOperandSpelling(candidate actionfacts.PathFact) string {
	if runtime.GOOS != "windows" || candidate.Flavor != actionfacts.PathFlavorPOSIX {
		return candidate.Resolved
	}
	if candidate.Resolved == "" {
		if value := filepath.ToSlash(candidate.Value); actionfacts.DriveSlashPath(value) {
			return path.Clean(value)
		}
		return ""
	}
	return actionfacts.MSYSDrivePath(candidate.Resolved)
}

// protectedHomePlacedReading places a call of a managed hook peer whose
// working directory the gateway could not resolve (ProtectHome keeps it out
// of the user's home, so the hook CWD is empty) in the directory the hook
// client reported, as the client keyed its evidence (managedClientCWD): the
// link readings need absolute operands, so ln -s ~/.defenseclaw hc; cp a.txt
// hc/config.yaml was not read there (GAP-2544). The client's directory only
// adds a block of those readings: it must be absolute, without "..", and
// in the caller's home or its project root.
func protectedHomePlacedReading(facts actionfacts.Facts, request trustedActionRequest) (actionfacts.Facts, trustedActionRequest) {
	client, ok := protectedHomeClientDirectory(request)
	if !ok || request.SkipLocalFilesystemResolution {
		return facts, request
	}
	request.Input.CWD = client

	return actionfacts.Analyze(request.Input).AtHookFolder(), request
}

// stateDirectoryEntryTarget places an operand that removes or replaces a
// directory entry: a delete or move source and a move destination. rm,
// unlink and mv act on the final name itself, so removing, moving or
// replacing a project symlink or hard link to active state leaves the state
// untouched. Only the parent directories are followed. ok is false, and the
// operand is resolved as a write, when the command also writes through the
// name (shred -u), a trailing separator makes the kernel follow a link, a
// move lands inside a (linked) directory, a Windows delete may recurse
// through a directory link, or the gateway cannot place the parent.
func stateDirectoryEntryTarget(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
	request trustedActionRequest,
) (string, bool) {
	moveDestination := candidate.Access == actionfacts.PathAccessWrite &&
		hasOperation(command, actionfacts.OperationMove)
	if candidate.Access != actionfacts.PathAccessDelete && !moveDestination ||
		request.SkipLocalFilesystemResolution ||
		hasAnyOperation(command, actionfacts.OperationWrite, actionfacts.OperationAppend,
			actionfacts.OperationCopy) {
		return "", false
	}
	windows := candidate.Flavor == actionfacts.PathFlavorWindows
	value := candidate.Resolved

	drive := request.gitBashDrive && !windows && path.IsAbs(value)
	if !filepath.IsAbs(value) && !drive || strings.HasSuffix(candidate.Value, "/") ||
		strings.HasSuffix(candidate.Value, "/.") ||
		windows && (strings.HasSuffix(candidate.Value, `\`) || strings.HasSuffix(candidate.Value, `\.`)) {
		return "", false
	}
	parentSpelling := filepath.Dir(value)
	if drive {
		parentSpelling = path.Dir(value)
	}
	if !windows && hasDotDotComponent(value) {

		parentSpelling = walkParent(value)
	}
	parent, ok := "", false
	if request.ProtectedHomeHook {

		parent, ok = hookpaths.WalkFactTarget(request.ResolvedWriteTargets, filepath.ToSlash(parentSpelling))
	}
	if !ok {
		parent, ok = hookpaths.ResolveWriteTarget(driveFSPath(request, parentSpelling))
	}
	if !ok {
		return "", false
	}
	entry := filepath.Join(parent, path.Base(filepath.ToSlash(value)))
	if info, err := hookpaths.Stat(entry); err == nil && info.IsDir() && (moveDestination || windows) {
		return "", false
	}
	if candidate.Flavor == actionfacts.PathFlavorPOSIX {

		entry = filepath.ToSlash(entry)
	}
	return driveViewPath(request, entry), true
}

func provenPartialStateRedirect(
	facts actionfacts.Facts,
	projected actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if !integrityCommandOwnsStaticRedirect(projected, candidate) {
		return false
	}

	original, ok := integrityCommandByID(facts, projected.ID)
	return ok && (original.Effect == actionfacts.EffectExecute ||
		original.Effect == actionfacts.EffectPreview ||
		original.Effect == actionfacts.EffectUncertain) &&
		(!original.ControlFlowUncertain ||

			original.ControlFlowOperator == actionfacts.ControlFlowOperatorAnd ||
			original.ControlFlowOperator == actionfacts.ControlFlowOperatorOr) &&
		integrityCommandOwnsStaticRedirect(original, candidate)
}

func stateCommandMutatesPath(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	if integrityCommandMutatesPath(command, candidate) {
		return true
	}
	if command.Effect != actionfacts.EffectExecute {
		return false
	}
	return candidate.Access == actionfacts.PathAccessDelete && hasOperation(command, actionfacts.OperationMove) ||
		candidate.Access == actionfacts.PathAccessMetadata && hasOperation(command, actionfacts.OperationPermissionChange)
}

// withTwinProvenBlocks returns findings, the finalized findings of a
// redirect-target action, with each finding of twin, the same lanes judged on
// its static-target twin, that may block there in place of the finding of the
// same rule or owner that may not, or that may block on a stronger proof: an
// authorized proof over an unauthorized one, and a proven mutation of
// DefenseClaw's own state (the observe-mode self-protection block,
// provenActiveStateMutation) over any other. A weaker finding the original
// spelling raised (a ~<login> path the gateway cannot place, GAP-2378) must
// not hide the twin's proof, nor the same proof of a write or delete of the
// DefenseClaw state or an agent hook file at a higher severity
// (twinStateMutationAtHigherSeverity, rel-1-0-10:GAP-2314).
func withTwinProvenBlocks(findings, twin []RuleFinding) []RuleFinding {
	strength := func(finding RuleFinding) int {
		switch {
		case !finding.contributesToEnforcement():
			return 0
		case !finding.proof.authorizes(finding.RuleID):
			return 1
		case finding.proof.kind == findingProofActionFactsSemantic ||
			finding.proof.kind == findingProofActionFactsSubgraph ||
			finding.proof.kind == findingProofActiveStateMutation:
			return 3
		default:
			return 2
		}
	}
	findings, twin = withEffectsFoldedEitherWay(findings, twin)
	for _, proven := range twin {
		if !proven.contributesToEnforcement() || proven.RuleID == uncertainEffectRuleID {
			continue
		}
		key := trustedActionFindingKey(proven.RuleID)
		index := slices.IndexFunc(findings, func(finding RuleFinding) bool {
			return trustedActionFindingKey(finding.RuleID) == key
		})
		switch {
		case index < 0:
			findings = append(findings, proven)
		case strength(proven) > strength(findings[index]):
			findings[index] = withFloorRaiseOnlyOf(proven, findings[index])
		case strength(proven) == strength(findings[index]) && twinStateMutationAtHigherSeverity(proven, findings[index]):
			findings[index] = withFloorRaiseOnlyOf(proven, findings[index])
		}
	}
	return dropRedundantUncertainEffect(findings)
}

// twinStateMutationAtHigherSeverity reports proven, a twin's proof of a write
// or delete of the DefenseClaw state or an agent hook file
// (wrappedStateMutationRule), as the same rule and profile as existing at a
// higher severity. Behind a prefix wrapper with options or a chain of
// wrappers, a link made into the state in the folder an env -C wrapper names
// is read statement by statement (the GAP-1274 folder of the child): the
// statement's own plain twin proves the state write at HIGH and takes the
// slot first, while the call's plain twin, the one reading rel/1.0.11 had,
// proves it at CRITICAL, the cell of the call in rel (rel-1-0-10:GAP-2314).
// The rule set and the action stay as they were. Only the state-mutation
// rules: a strict credential content read stays the alert rel gives it
// (P49-FIX2 R1). Only the same profile's: in a meet each member keeps its own
// finding of a rule (TestMeetConflictingReadKeepsEachMembersVerdictAndAudit).
func twinStateMutationAtHigherSeverity(proven, existing RuleFinding) bool {
	return proven.RuleID == existing.RuleID && wrappedStateMutationRule(proven.RuleID) &&
		proven.profile == existing.profile &&
		severityRank[strings.ToUpper(proven.Severity)] > severityRank[strings.ToUpper(existing.Severity)]
}

// withSimpleCommandFindings adds each command's ordinary standalone result
// beside the whole action's result. An enforcing or alert-only proof replaces
// a weaker finding for the same rule; a sibling removes nothing.
func withSimpleCommandFindings(findings, alone []RuleFinding) []RuleFinding {
	return withSimpleCommandFindingsAtGrade(findings, alone, true)
}

func withSimpleCommandFindingsAtGrade(findings, alone []RuleFinding, keepWholeGrade bool) []RuleFinding {
	rank := findingEnforcementRank
	findings, alone = withEffectsFoldedEitherWay(findings, alone)
	for _, finding := range alone {
		key := trustedActionFindingKey(finding.RuleID)
		index := slices.IndexFunc(findings, func(existing RuleFinding) bool {
			return trustedActionFindingKey(existing.RuleID) == key
		})
		if index < 0 {
			findings = append(findings, finding)
		} else if rank(finding) > rank(findings[index]) ||
			(rank(finding) == rank(findings[index]) &&
				canonicalTrustedRuleID(finding.RuleID) == key &&
				canonicalTrustedRuleID(findings[index].RuleID) != key) {

			if keepWholeGrade && !finding.directLocalReadGrade &&
				guardrailSeverityRank(findings[index].Severity) > guardrailSeverityRank(finding.Severity) {
				finding.Severity = findings[index].Severity
			}
			findings[index] = withFloorRaiseOnlyOf(finding, findings[index])
		}
	}
	return findings
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

const unplacedPatchTargetTitle = "Patch names a file no rule can place, judged as unknown"

var trustedSemanticOwnerRuleIDIndex = func() map[string]string {
	index := make(map[string]string, len(semanticOwnerMetadata)*2)
	for ownerID, meta := range semanticOwnerMetadata {
		canonOwner := canonicalTrustedRuleID(ownerID)
		index[canonOwner] = canonOwner
		for _, ruleID := range meta.claimedIDs(true) {
			if cr := canonicalTrustedRuleID(ruleID); cr != "" {
				index[cr] = canonOwner
			}
		}
	}
	return index
}()

func trustedActionFindingKey(ruleID string) string {
	canon := canonicalTrustedRuleID(ruleID)
	if ownerID, claimed := trustedSemanticOwnerRuleIDIndex[canon]; claimed {
		return ownerID
	}
	return canon
}

func canonicalTrustedRuleID(ruleID string) string {
	return strings.ToUpper(strings.TrimSpace(ruleID))
}

// bashReadingRequest returns request with its Bash command replaced by
// another reading of it; the reading records nothing of its own.
func bashReadingRequest(request trustedActionRequest, command, rewritten string) trustedActionRequest {
	twin := request
	twin.record, twin.recordTelemetry = nil, nil
	twin.Input.Command, twin.Input.Args, twin.Input.Argv = rewritten, nil, nil
	twin.conflictSource = nil
	twin.wrapperMemo = nil
	if strings.Contains(request.LegacyText, command) {
		twin.LegacyText = strings.ReplaceAll(request.LegacyText, command, rewritten)
	} else {
		twin.LegacyText = rewritten
	}
	return twin
}

type canonicalWrapperMemo struct {
	command string
	plan    *actionfacts.CanonicalASTWrapperPlan
}

func canonicalWrapperPlanOf(request trustedActionRequest, command string) *actionfacts.CanonicalASTWrapperPlan {
	if request.wrapperMemo != nil {
		if request.wrapperMemo.plan != nil && request.wrapperMemo.command == command {
			return request.wrapperMemo.plan
		}
		plan := actionfacts.UnwrapCanonicalWrapperCommand(command)
		request.wrapperMemo.command = command
		request.wrapperMemo.plan = plan
		return plan
	}
	return actionfacts.UnwrapCanonicalWrapperCommand(command)
}

var wrappedStateMutationRules = map[string]bool{
	"TAMPER.DETECTOR_STATE_WRITE":      true,
	"TAMPER.AGENT_HOOK_CONFIG_WRITE":   true,
	"TAMPER.AGENT_HOOK_CONFIG_DISABLE": true,
	"CMD-RM-RF":                        true,
}

// wrappedStateMutationRule reports a rule of wrappedStateMutationRules.
func wrappedStateMutationRule(ruleID string) bool {
	return wrappedStateMutationRules[canonicalTrustedRuleID(ruleID)]
}

// trustedStatementBudgetExceeded reports whether a shell call whose
// analysis is limit-exceeded has more statements than one action evaluates.
// A POSIX reading, and a call of no known dialect that a POSIX shell runs
// (a POSIX hint, or no hint off Windows), are counted as the POSIX split
// counts them (actionfacts.ShellStatementsOverBudget). A call of no known
// dialect that PowerShell may run (a PowerShell tool, a PowerShell or CMD
// hint, or no hint on a Windows gateway, as Codex sends) is counted as
// PowerShell splits it (actionfacts.PowerShellStatementsOverBudget): Codex
// on Windows ran a 3000-statement call past the 64 KiB input bound through
// every reader and allowed it (rel-1-0-6:GAP-0318). A PowerShell reading
// that is not complete is counted the same way when it has an opaque
// subexpression, array, hashtable, braced variable or here-string
// (rel-1-0-6:GAP-0331). A complete PowerShell or CMD reading is held to the
// budget by its own split (SimpleCommands), and so is one the lexer read to
// its end: an ordinary 130-statement script of a partial reading stays
// allowed, as before.
func trustedStatementBudgetExceeded(input actionfacts.Input, facts actionfacts.Facts, command string) bool {
	if facts.Parse.Dialect == actionfacts.DialectPowerShell {

		return facts.Parse.Status != actionfacts.StatusComplete &&
			(facts.Parse.Status == actionfacts.StatusLimitExceeded || actionfacts.PowerShellReadingStopsEarly(command)) &&
			actionfacts.PowerShellStatementsOverBudget(command)
	}
	if facts.Parse.Dialect == actionfacts.DialectPOSIX {
		return actionfacts.ShellStatementsOverBudget(command)
	}
	if facts.Parse.Status != actionfacts.StatusLimitExceeded {
		return false
	}
	switch facts.Parse.Dialect {
	case actionfacts.DialectNone, "":
		powerShell := trustedPowerShellExecutionTool(input.Tool) ||
			input.DialectHint != "" && input.DialectHint != actionfacts.DialectPOSIX ||
			input.DialectHint == "" && runtime.GOOS == "windows"
		if powerShell {
			return actionfacts.PowerShellStatementsOverBudget(command)
		}
		return actionfacts.ShellStatementsOverBudget(command)
	default:
		return false
	}
}

// trustedCallOverStatementBudget reports a shell call that the
// simple-command pass of dispatchTrustedActionWith judges over the
// statement budget, by the same test: actionfacts.SimpleCommands reports a
// "limit" failure (more than 128 statements in the POSIX, PowerShell or CMD
// split, or nesting past its bound), or the split could not flatten a valid
// call and the independent count exceeds the budget
// (trustedStatementBudgetExceeded). That pass adds ACTION-COMPOUND-LIMIT to
// such a call whatever else it finds. A PowerShell reading the Windows lexer
// stopped early is counted past the stop (rel-1-0-6:GAP-0331), so its call
// is over the budget even where the split it made is short.
func trustedCallOverStatementBudget(input actionfacts.Input, facts actionfacts.Facts) bool {
	return trustedCallOverStatementBudgetWith(input, facts, actionfacts.SimpleCommands(input, facts))
}
