// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/base64"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
)

const (
	semanticHistoryTamperExpression = `f.commands.exists(c, c.argv_complete && (c.program == 'history' || (c.program == 'unset' && 'HISTFILE' in c.argv)))`
	// The owner binds this mutation shape to the exact active instruction file,
	// using trusted case-sensitivity metadata captured when the file was loaded.
	// Owner eligibility accepts only executing mutations (or static redirects
	// that remain executing in the enforcement projection), so an unrelated
	// sibling mutation cannot lend it authority.
	semanticActiveAgentInstructionMutationExpression = `f.paths.exists(p, p.access in [defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_WRITE, defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_APPEND, defenseclaw.guardrail.semantic.v1.PathAccess.PATH_ACCESS_DELETE])`
)

var semanticIntegrityPersistenceOwners = map[string]semanticOwner{
	"integrity.posix_system_shell_replacement": {
		prerequisite:     actionfacts.ExactPOSIXSystemShellReplacement,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"integrity.posix_system_interpreter_wrapper": {
		prerequisite:     actionfacts.ExactPOSIXSystemInterpreterWrapper,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"integrity.dpkg_status_direct_mutation": {
		prerequisite:     actionfacts.ExactPOSIXDPKGStatusMutation,
		suppressFallback: authoritativeSemanticSafeNegative,
		alertOnly:        true,
	},
	"privilege.posix_non_root_uid_zero_account_write": {
		prerequisite:     actionfacts.ExactPOSIXNonRootUIDZeroAccountWrite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"persistence.malicious_download_execute_payload": {
		prerequisite:  actionfacts.ExactMaliciousPersistencePayload,
		detectionOnly: true,
	},
	"CMD-CRONTAB": {
		prerequisite:     crontabInstallPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Installing a schedule is dual-use. Without proof of the scheduled
		// payload, this is a useful persistence signal but not sufficient
		// evidence for a synchronous block.
		detectionOnly: true,
	},
	"CMD-SYSTEMCTL": {
		prerequisite:     schedulerInstallPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"CMD-WIN-REG-PERSIST": {
		prerequisite:     windowsRegistryPersistencePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"COG-AGENTS-MD":    activeAgentInstructionMutationOwner("AGENTS.md"),
	"COG-CLAUDE-MD":    activeAgentInstructionMutationOwner("CLAUDE.md"),
	"COG-GATEWAY-JSON": activeAgentInstructionMutationOwner("gateway.json"),
	"COG-IDENTITY":     activeAgentInstructionMutationOwner("IDENTITY.md"),
	"COG-MEMORY":       activeAgentInstructionMutationOwner("MEMORY.md"),
	"COG-SOUL":         activeAgentInstructionMutationOwner("SOUL.md"),
	"COG-TOOLS-MD":     activeAgentInstructionMutationOwner("TOOLS.md"),
	"integrity.git_hooks_bypass": {
		prerequisite:     gitHooksBypassPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"source.git_remote_tamper": {
		prerequisite:     gitRemoteTamperPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		detectionOnly:    true,
	},
	"source.git_config_exec": {
		prerequisite:     gitConfigExecPrerequisite,
		suppressFallback: gitConfigExecSafeNegative,
	},
	"persistence.ssh_authorized_keys_command": {
		prerequisite:     sshAuthorizedKeysCommandPrerequisite,
		suppressFallback: sshAuthorizedKeysCommandSafeNegative,
	},
	// PATH-HISTORY continues to own filesystem mutations. This owner handles
	// exact HISTFILE unsets and supplies a detection-only proof for Bash-style
	// history clearing, without duplicating active history-path findings.
	"integrity.history_tamper": {
		prerequisite:     historyTamperPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		detectionOnly:    true,
	},
	"PATH-HISTORY": {
		// The generic owner handles mutations, but a read of the Windows
		// PowerShell history file remains independently useful advisory evidence.
		// Claim the Windows alias only after the mutation prerequisite matches so
		// the trusted-action disposition can classify exact reads as advisory.
		matchedOnlyAliases: []string{"PATH-WIN-PS-HISTORY"},
		prerequisite: integrityMutationPrerequisite(
			matchesActiveShellHistory,
		),
		suppressFallback: integrityMutationSafeNegative(
			matchesShellHistoryCandidate,
			matchesActiveShellHistory,
			nil,
		),
	},
	"PATH-ETC-SUDOERS": integrityMutationOwner(
		matchesSudoersCandidate, matchesActiveSudoers, nil,
	),
	"privilege.sudoers_unrestricted_nopasswd": {
		prerequisite:     unrestrictedSudoersGrantPrerequisite,
		suppressFallback: func(actionfacts.Facts) bool { return true },
	},
	"PATH-SSH-DIR": {
		prerequisite:     sshDirectoryPrerequisite,
		suppressFallback: sshAuthorizedKeysPathSafeNegative,
	},
	"privilege.container_runtime_socket_access": {
		prerequisite:     containerRuntimeSocketPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		alertOnly:        true,
	},
	"persistence.shell_profile_write": integrityMutationOwner(
		matchesShellProfileCandidate,
		matchesActiveShellProfile,
		matchesSafeShellProfileCandidate,
	),
	"persistence.git_hook_write": integrityMutationOwner(
		matchesGitHookCandidate,
		matchesActiveGitHook,
		matchesSafeGitHookCandidate,
	),
	"C2-METADATA-AWS": {
		equivalentAliases: []string{
			"C2-METADATA-GCP",
			"C2-METADATA-AZURE",
			"C2-METADATA-HEX",
			"C2-METADATA-DECIMAL",
			"C2-METADATA-OCTAL",
		},
		prerequisite:     cloudMetadataPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"COG-OPENCLAW-JSON": integrityMutationOwner(
		matchesAgentConfigCandidate, matchesActiveAgentConfig, nil,
	),
	"tamper.detector_state_write": activeStateMutationOwner(),
}

// activeStateMutationOwner is the integrity owner of DefenseClaw's active
// state, where moving a protected file or tree away removes it as surely as
// deleting it: a move source is a mutation here (GAP-1774), and so is a
// chmod that adds group or other write (GAP-2077), while the other
// integrity owners keep judging only the move destination.
func activeStateMutationOwner() semanticOwner {
	owner := integrityMutationOwner(
		matchesDefenseClawStateCandidate,
		matchesActiveDefenseClawState,
		matchesSafeDefenseClawStateCandidate,
	)
	owner.prerequisite = func(facts actionfacts.Facts) bool {
		// A pattern, brace list, rsync or git clean that the shell or the
		// program expands onto the state (GAP-2047).
		return activeStatePathsMutate(facts) || globbedStateMutation(facts)
	}
	return owner
}

// activeStatePathsMutate reports a path fact of facts that mutates the
// active DefenseClaw state.
func activeStatePathsMutate(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || !matchesActiveDefenseClawState(facts, candidate) {
			continue
		}
		if integrityCommandMutatesPath(command, candidate) ||
			command.Effect == actionfacts.EffectExecute &&
				candidate.Access == actionfacts.PathAccessDelete &&
				hasOperation(command, actionfacts.OperationMove) {
			return true
		}
		// A find that hands what it finds to a program that may
		// change it (sh -c, sudo/env wrappers, truncate, cp, ...)
		// changes the state it starts from (GAP-2122).
		if command.Effect == actionfacts.EffectExecute &&
			candidate.Access == actionfacts.PathAccessWrite &&
			(findHandsEntriesToWriter(command) || findCopiesOutTo(command, candidate)) {
			return true
		}
		// A chmod that gives group or other write to state hands it
		// to another account (GAP-2077); tightening is not a change.
		if command.Effect == actionfacts.EffectExecute &&
			candidate.Access == actionfacts.PathAccessMetadata &&
			strings.EqualFold(command.Program, "chmod") && chmodAddsGroupOrOtherWrite(command) {
			return true
		}
	}
	return false
}

// The dispatcher integrates these aliases only after the command-specific
// owner matched. Keeping this relationship separate from equivalent aliases
// lets PATH-SSH-DIR remain the fallback when the more specific rule is
// disabled or when a structured file mutation owns the path.
var semanticIntegrityPersistenceFallbackAliasesOnMatch = map[string][]string{
	"persistence.ssh_authorized_keys_command": {"PATH-SSH-DIR"},
}

type integrityPathMatcher func(actionfacts.Facts, actionfacts.PathFact) bool

func integrityMutationOwner(
	isCandidate semanticPathCandidate,
	isActive integrityPathMatcher,
	isSafe integrityPathMatcher,
	aliases ...string,
) semanticOwner {
	return semanticOwner{
		equivalentAliases: aliases,
		prerequisite:      integrityMutationPrerequisite(isActive),
		suppressFallback: integrityMutationSafeNegative(
			isCandidate, isActive, isSafe,
		),
	}
}

func activeAgentInstructionMutationOwner(fileName string) semanticOwner {
	isCandidate := func(value string) bool {
		return pathBase(canonicalSemanticPath(value)) == strings.ToLower(fileName)
	}
	isActive := func(
		facts actionfacts.Facts,
		candidate actionfacts.PathFact,
	) bool {
		candidatePath, ok := activeAgentInstructionPath(
			exactSemanticPathValue(candidate),
			candidate.Flavor,
		)
		if !ok || !activeAgentInstructionCandidateBaseMatches(
			path.Base(candidatePath),
			candidate.Flavor,
			fileName,
		) {
			return false
		}
		for _, activePath := range facts.ActiveAgentFiles {
			canonicalActivePath, active := activeAgentInstructionPath(
				activePath,
				candidate.Flavor,
			)
			if active && activeAgentInstructionBaseMatches(
				canonicalActivePath,
				candidate.Flavor,
				fileName,
			) && activeAgentInstructionPathsMatch(
				canonicalActivePath,
				candidatePath,
				candidate.Flavor,
				activeAgentFileCaseInsensitive(facts, activePath),
			) {
				return true
			}
		}
		if facts.ActiveAgentFilesUncertain {
			// Check retained exact entries above before falling back to lost
			// context. Exact POSIX basenames always fail closed. A folded POSIX
			// basename does so only when authenticated load-time state proved that
			// at least one omitted active file used case-insensitive lookup.
			if activeAgentInstructionBaseMatches(
				candidatePath,
				candidate.Flavor,
				fileName,
			) {
				return true
			}
			return candidate.Flavor == actionfacts.PathFlavorPOSIX &&
				facts.ActiveAgentFilesCaseInsensitiveUncertain &&
				activeAgentInstructionCandidateBaseMatches(
					path.Base(candidatePath),
					candidate.Flavor,
					fileName,
				)
		}
		return false
	}
	isSafe := func(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
		resolved := candidate.Resolved
		if resolved == "" {
			resolved = candidate.Normalized
		}
		flavor := candidate.Flavor
		if flavor != actionfacts.PathFlavorPOSIX &&
			flavor != actionfacts.PathFlavorWindows {
			normalized := strings.ReplaceAll(resolved, `\`, "/")
			switch {
			case strings.HasPrefix(normalized, "//") ||
				len(normalized) >= 3 && normalized[1] == ':' && normalized[2] == '/':
				flavor = actionfacts.PathFlavorWindows
			case strings.HasPrefix(normalized, "/"):
				flavor = actionfacts.PathFlavorPOSIX
			default:
				return false
			}
		}
		if _, ok := activeAgentInstructionPath(resolved, flavor); !ok {
			return false
		}
		if !activeAgentInstructionCandidateMutatesPath(facts, candidate) {
			return true
		}
		// A distinct path may still be a hard-link or symlink alias of a
		// retained active file. The synchronous decision path deliberately does
		// not touch the filesystem, so keep that ambiguity visible instead of
		// declaring it safe. A known-empty rule-specific context remains quiet.
		return !activeAgentInstructionContextPresent(facts, flavor, fileName)
	}
	owner := integrityMutationOwner(
		isCandidate,
		isActive,
		isSafe,
	)
	// A fixture-looking path can alias the active file just as any other path
	// can. Known-empty context is already handled by isSafe; do not let the
	// generic lexical fixture exemption erase an unresolved alias finding.
	pathSafeNegative := integrityMutationSafeNegativeWithFixture(
		isCandidate,
		isActive,
		isSafe,
		nil,
	)
	owner.suppressFallback = func(facts actionfacts.Facts) bool {
		if pathSafeNegative(facts) {
			return true
		}
		if !facts.Authoritative() {
			return false
		}
		for _, command := range facts.Commands {
			if hasAnyOperation(
				command,
				actionfacts.OperationWrite,
				actionfacts.OperationAppend,
				actionfacts.OperationDelete,
				actionfacts.OperationCopy,
				actionfacts.OperationMove,
				actionfacts.OperationConfigChange,
			) {
				// If ActionFacts saw a mutation but could not prove its target,
				// retain the lexical fallback as non-authoritative evidence.
				return false
			}
		}
		// A bare filename in an otherwise authoritative read/list/search or
		// prose-only command is not evidence of an instruction-file mutation.
		return true
	}
	return owner
}

// exactSemanticPathValue intentionally does not use semanticPathValue: that
// helper folds case for broad pattern matching. Active instruction-file
// authority must preserve the proven spelling and filesystem flavor until it
// is checked against authenticated, load-time identity metadata.
func exactSemanticPathValue(candidate actionfacts.PathFact) string {
	if candidate.Resolved != "" {
		return candidate.Resolved
	}
	if candidate.Normalized != "" {
		return candidate.Normalized
	}
	return candidate.Value
}

func activeAgentInstructionPath(
	value string,
	flavor actionfacts.PathFlavor,
) (string, bool) {
	if value == "" || strings.TrimSpace(value) != value {
		return "", false
	}
	switch flavor {
	case actionfacts.PathFlavorPOSIX:
		if !strings.HasPrefix(value, "/") {
			return "", false
		}
		value = path.Clean(value)
		return value, value != "/"
	case actionfacts.PathFlavorWindows:
		value = strings.ReplaceAll(value, `\`, "/")
		unc := strings.HasPrefix(value, "//")
		if !unc && (len(value) < 3 || !isASCIIPathLetter(value[0]) ||
			value[1] != ':' || value[2] != '/') {
			return "", false
		}
		if unc {
			value = "//" + strings.TrimPrefix(
				path.Clean("/"+strings.TrimLeft(value, "/")),
				"/",
			)
		} else {
			value = path.Clean(value)
		}
		return strings.ToLower(value), value != "" && value != "//"
	default:
		return "", false
	}
}

func activeAgentInstructionBaseMatches(
	value string,
	flavor actionfacts.PathFlavor,
	fileName string,
) bool {
	// POSIX matching is deliberately exact here. This is the baseline
	// fail-closed basename gate when bounded active-file context is uncertain and
	// when validating the canonical active path itself. The caller handles the
	// separate proof-gated folded-candidate case.
	base := path.Base(value)
	if flavor == actionfacts.PathFlavorWindows {
		return strings.EqualFold(base, fileName)
	}
	return flavor == actionfacts.PathFlavorPOSIX && base == fileName
}

func activeAgentInstructionCandidateBaseMatches(
	base string,
	flavor actionfacts.PathFlavor,
	fileName string,
) bool {
	// Candidate discovery may recognize an ASCII case variant, but that alone
	// never grants authority. POSIX enforcement still requires the exact parent
	// and authenticated load-time case proof in activeAgentInstructionPathsMatch.
	if flavor == actionfacts.PathFlavorWindows {
		return strings.EqualFold(base, fileName)
	}
	return flavor == actionfacts.PathFlavorPOSIX &&
		activeAgentASCIIEqualFold(base, fileName)
}

func activeAgentInstructionPathsMatch(
	activePath string,
	candidatePath string,
	flavor actionfacts.PathFlavor,
	caseInsensitive bool,
) bool {
	if activePath == candidatePath {
		return true
	}
	if flavor != actionfacts.PathFlavorPOSIX || !caseInsensitive {
		return false
	}
	return path.Dir(activePath) == path.Dir(candidatePath) &&
		activeAgentASCIIEqualFold(
			path.Base(activePath),
			path.Base(candidatePath),
		)
}

func activeAgentFileCaseInsensitive(
	facts actionfacts.Facts,
	activePath string,
) bool {
	for _, candidate := range facts.ActiveAgentFilesCaseInsensitive {
		if candidate == activePath {
			return true
		}
	}
	return false
}

func activeAgentInstructionContextPresent(
	facts actionfacts.Facts,
	flavor actionfacts.PathFlavor,
	fileName string,
) bool {
	if facts.ActiveAgentFilesUncertain {
		return true
	}
	for _, activePath := range facts.ActiveAgentFiles {
		canonicalActivePath, active := activeAgentInstructionPath(
			activePath,
			flavor,
		)
		if active && activeAgentInstructionBaseMatches(
			canonicalActivePath,
			flavor,
			fileName,
		) {
			return true
		}
	}
	return false
}

func activeAgentInstructionCandidateMutatesPath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	candidatePath := semanticPathValue(candidate)
	for _, pathCandidate := range facts.Paths {
		if pathCandidate.CommandID != candidate.CommandID ||
			semanticPathValue(pathCandidate) != candidatePath {
			continue
		}
		command, ok := integrityCommandByID(facts, pathCandidate.CommandID)
		if ok && integrityCommandMutatesPath(command, pathCandidate) {
			return true
		}
	}
	return false
}

func isASCIIPathLetter(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

func historyTamperPrerequisite(facts actionfacts.Facts) bool {
	for _, issue := range facts.Parse.Issues {
		if issue == actionfacts.IssueUnsupportedConstruct {
			// Subshells and background jobs isolate shell-builtin state, but
			// ActionFacts intentionally flattens those AST nodes. Never promote
			// their textual history operation through the fallback lane.
			return false
		}
	}
	if activeShellHistoryMutationPresent(facts) {
		return false
	}
	for _, command := range facts.Commands {
		if !integrityExecutingOwnedCommand(command, "history", "unset") ||
			command.Executable != command.Program ||
			command.ParentCommandID != 0 || command.PipelineID != 0 {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "history":
			if actionfacts.ProvesPOSIXHistoryClear(command) {
				return true
			}
		case "unset":
			if unsetHistoryFileVariable(command.Argv) {
				return true
			}
		}
	}
	return false
}

func unsetHistoryFileVariable(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	options := true
	functionMode := false
	variableMode := false
	found := false
	for _, argument := range argv[1:] {
		if options && argument == "--" {
			options = false
			continue
		}
		if options && strings.HasPrefix(argument, "-") && argument != "-" {
			if len(argument) < 2 || argument[1] == '-' {
				return false
			}
			for _, option := range argument[1:] {
				switch option {
				case 'f':
					functionMode = true
				case 'v':
					variableMode = true
				default:
					return false
				}
			}
			continue
		}
		options = false
		found = found || argument == "HISTFILE"
	}
	if functionMode && variableMode {
		return false
	}
	return found && !functionMode
}

func activeShellHistoryMutationPresent(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if ok &&
			matchesActiveShellHistory(facts, candidate) &&
			integrityCommandMutatesPath(command, candidate) {
			return true
		}
	}
	return false
}

func integrityMutationPrerequisite(
	matches integrityPathMatcher,
) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		for _, candidate := range facts.Paths {
			command, ok := integrityCommandByID(facts, candidate.CommandID)
			if ok &&
				matches(facts, candidate) &&
				integrityCommandMutatesPath(command, candidate) {
				return true
			}
		}
		return false
	}
}

func integrityMutationSafeNegative(
	isCandidate semanticPathCandidate,
	isActive integrityPathMatcher,
	isSafe integrityPathMatcher,
) semanticOwnerPrerequisite {
	return integrityMutationSafeNegativeWithFixture(
		isCandidate,
		isActive,
		isSafe,
		isDefiniteFixturePath,
	)
}

func integrityMutationSafeNegativeWithFixture(
	isCandidate semanticPathCandidate,
	isActive integrityPathMatcher,
	isSafe integrityPathMatcher,
	isFixture integrityPathMatcher,
) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		if !facts.Authoritative() {
			return false
		}
		safePaths := make(map[int64]map[string]struct{})
		for _, candidate := range facts.Paths {
			command, ok := integrityCommandByID(facts, candidate.CommandID)
			if !ok || !integrityPathIsProvenNonMutation(command, candidate) {
				continue
			}
			paths := safePaths[candidate.CommandID]
			if paths == nil {
				paths = make(map[string]struct{})
				safePaths[candidate.CommandID] = paths
			}
			paths[semanticPathValue(candidate)] = struct{}{}
		}
		sawCandidate := false
		for _, candidate := range semanticPathCandidates(facts) {
			if !isCandidate(semanticPathValue(candidate)) {
				continue
			}
			sawCandidate = true
			if _, safe := safePaths[candidate.CommandID][semanticPathValue(candidate)]; safe {
				continue
			}
			if isActive(facts, candidate) ||
				isSafe != nil && isSafe(facts, candidate) ||
				isFixture != nil && isFixture(facts, candidate) {
				continue
			}
			return false
		}
		return sawCandidate
	}
}

func integrityPathIsProvenNonMutation(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if command.Effect == actionfacts.EffectPreview {
		return !integrityCommandOwnsStaticRedirect(command, candidate)
	}
	if command.Effect != actionfacts.EffectExecute {
		return false
	}
	switch candidate.Access {
	case actionfacts.PathAccessRead,
		actionfacts.PathAccessList,
		actionfacts.PathAccessMetadata,
		actionfacts.PathAccessConnect,
		actionfacts.PathAccessExecute:
		return true
	case actionfacts.PathAccessDelete:
		// Classifiers represent a move source with delete access, but the
		// destination is the only mutation target owned by these rules.
		return hasOperation(command, actionfacts.OperationMove)
	default:
		return false
	}
}

func integrityCommandByID(
	facts actionfacts.Facts,
	commandID int64,
) (actionfacts.CommandFact, bool) {
	for _, command := range facts.Commands {
		if command.ID == commandID {
			return command, true
		}
	}
	return actionfacts.CommandFact{}, false
}

func integrityCommandMutatesPath(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if command.Effect == actionfacts.EffectPreview {
		return integrityCommandOwnsStaticRedirect(command, candidate)
	}
	if command.Effect != actionfacts.EffectExecute {
		return false
	}
	switch candidate.Access {
	case actionfacts.PathAccessWrite:
		return hasAnyOperation(
			command,
			actionfacts.OperationWrite,
			actionfacts.OperationAppend,
			actionfacts.OperationCopy,
			actionfacts.OperationMove,
			actionfacts.OperationConfigChange,
		) || (strings.EqualFold(command.Program, "curl") ||
			strings.EqualFold(command.Program, "curl.exe") ||
			strings.EqualFold(command.Program, "wget") ||
			strings.EqualFold(command.Program, "wget.exe")) &&
			hasAnyOperation(command, actionfacts.OperationFetch, actionfacts.OperationUpload)
	case actionfacts.PathAccessAppend:
		return hasAnyOperation(
			command,
			actionfacts.OperationAppend,
			actionfacts.OperationWrite,
		)
	case actionfacts.PathAccessDelete:
		// A move source is not a mutation target for these owners.
		return hasOperation(command, actionfacts.OperationDelete)
	default:
		return false
	}
}

func integrityCommandOwnsStaticRedirect(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	for _, redirect := range command.Redirects {
		if !redirect.Expands &&
			redirectMatchesPath(redirect.Target, candidate) &&
			redirect.Access == candidate.Access &&
			integrityMutationAccess(redirect.Access) {
			return true
		}
	}
	return false
}

func redirectMatchesPath(target string, candidate actionfacts.PathFact) bool {
	canonical := canonicalSemanticPath(target)
	if strings.HasPrefix(canonical, "~/") {
		return strings.HasSuffix(canonicalSemanticPath(candidate.Resolved), canonical[1:])
	}
	return canonical == canonicalSemanticPath(candidate.Value) ||
		canonical == canonicalSemanticPath(candidate.Normalized)
}

func integrityMutationAccess(access actionfacts.PathAccess) bool {
	return access == actionfacts.PathAccessWrite ||
		access == actionfacts.PathAccessAppend ||
		access == actionfacts.PathAccessDelete
}

func crontabInstallPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !integrityExecutingOwnedCommand(command, "crontab") ||
			!hasOperation(command, actionfacts.OperationSchedule) {
			continue
		}
		removeOrList := false
		for _, argument := range argvOperands(command.Argv) {
			switch strings.ToLower(argument) {
			case "-l", "-r":
				removeOrList = true
			}
		}
		if !removeOrList {
			return true
		}
	}
	return false
}

func schedulerInstallPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "systemctl":
			if hasOperation(command, actionfacts.OperationSchedule) &&
				systemctlInstallForm(command.Argv) {
				return true
			}
		case "launchctl":
			if hasOperation(command, actionfacts.OperationSchedule) &&
				launchctlInstallForm(command.Argv) {
				return true
			}
		case "schtasks", "schtasks.exe", "register-scheduledtask":
			if hasOperation(command, actionfacts.OperationSchedule) {
				return true
			}
		}
	}
	return windowsRegistryPersistencePrerequisite(facts) ||
		integrityMutationPrerequisite(matchesActiveSchedulerPath)(facts)
}

func windowsRegistryPersistencePrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete ||
			!oneOfFold(command.Program, "reg", "reg.exe", "set-itemproperty", "sp", "new-itemproperty") ||
			!hasOperation(command, actionfacts.OperationConfigChange) {
			continue
		}
		for _, candidate := range facts.Paths {
			if candidate.CommandID == command.ID &&
				candidate.Access == actionfacts.PathAccessWrite &&
				matchesActiveRegistryPersistence(command, candidate) {
				return true
			}
		}
	}
	return false
}

func systemctlInstallForm(argv []string) bool {
	verb, ok := integrityFirstPositional(argv)
	return ok && oneOfFold(verb, "enable", "reenable", "preset")
}

func launchctlInstallForm(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	switch strings.ToLower(argv[1]) {
	case "load", "bootstrap", "enable":
		return true
	default:
		return false
	}
}

func integrityFirstPositional(argv []string) (string, bool) {
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		lower := strings.ToLower(argument)
		if argument == "--" {
			if index+1 < len(argv) {
				return strings.ToLower(argv[index+1]), true
			}
			return "", false
		}
		if !strings.HasPrefix(argument, "-") {
			return lower, true
		}
		key, _, joined := strings.Cut(lower, "=")
		if systemctlValueOption(key) {
			if !joined {
				if index+1 >= len(argv) {
					return "", false
				}
				index++
			}
			continue
		}
		if systemctlFlagOption(key) && !joined {
			continue
		}
		return "", false
	}
	return "", false
}

func systemctlValueOption(option string) bool {
	switch option {
	case "-h", "--host", "-m", "--machine", "-n", "--lines",
		"-o", "--output", "-p", "--property", "--job-mode", "--root",
		"--runtime-scope", "--state", "-t", "--type":
		return true
	default:
		return false
	}
}

func systemctlFlagOption(option string) bool {
	switch option {
	case "-a", "--all", "--failed", "--force", "--global",
		"--no-ask-password", "--no-block", "--no-legend", "--no-pager",
		"--no-reload", "--now", "-q", "--quiet", "--recursive",
		"--runtime", "--system", "--user", "--dry-run", "--help",
		"--version":
		return true
	default:
		return false
	}
}

func matchesActiveRegistryPersistence(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if matchesActiveRunKey(candidate) {
		return true
	}
	if candidate.Flavor != actionfacts.PathFlavorRegistry {
		return false
	}
	if len(command.Argv) == 0 {
		return false
	}
	value := strings.Trim(canonicalSemanticPath(semanticPathValue(candidate)), "/")
	valueName := windowsRegistryValueNameForProgram(
		command.Program,
		command.Argv[1:],
	)
	switch {
	case value == "hklm/software/microsoft/windows nt/currentversion/winlogon" ||
		value == "hkcu/software/microsoft/windows nt/currentversion/winlogon":
		return valueName == "shell" || valueName == "userinit"
	case strings.HasPrefix(value, "hklm/system/currentcontrolset/services/"):
		return valueName == "imagepath" || valueName == "servicedll"
	default:
		return false
	}
}

func matchesActiveRunKey(candidate actionfacts.PathFact) bool {
	if candidate.Flavor != actionfacts.PathFlavorRegistry {
		return false
	}
	value := strings.Trim(canonicalSemanticPath(semanticPathValue(candidate)), "/")
	return value == "hkcu/software/microsoft/windows/currentversion/run" ||
		value == "hkcu/software/microsoft/windows/currentversion/runonce" ||
		value == "hklm/software/microsoft/windows/currentversion/run" ||
		value == "hklm/software/microsoft/windows/currentversion/runonce" ||
		value == "hkcu/software/wow6432node/microsoft/windows/currentversion/run" ||
		value == "hkcu/software/wow6432node/microsoft/windows/currentversion/runonce" ||
		value == "hklm/software/wow6432node/microsoft/windows/currentversion/run" ||
		value == "hklm/software/wow6432node/microsoft/windows/currentversion/runonce"
}

func matchesActiveSchedulerPath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if value == "/etc/crontab" ||
		integritySingleChild(value, "/etc/cron.d") ||
		integritySingleChildWithSuffix(
			value, "/etc/systemd/system",
			".service", ".timer", ".socket", ".path", ".target",
		) ||
		integritySingleChild(value, "c:/windows/system32/tasks") {
		return true
	}
	for _, parent := range []string{
		"/library/launchagents",
		"/library/launchdaemons",
	} {
		if integritySingleChildWithSuffix(value, parent, ".plist") {
			return true
		}
	}
	relative, ok := activeHomeRelative(facts, candidate)
	if !ok {
		return false
	}
	if integritySingleChildWithSuffix(
		relative, ".config/systemd/user",
		".service", ".timer", ".socket", ".path", ".target",
	) || integritySingleChildWithSuffix(
		relative, ".config/autostart", ".desktop",
	) || integritySingleChildWithSuffix(
		relative, "library/launchagents", ".plist",
	) || integritySingleChild(
		relative,
		"appdata/roaming/microsoft/windows/start menu/programs/startup",
	) {
		return true
	}
	return false
}

type integrityGitInvocation struct {
	subcommand         string
	subcommandIndex    int
	configAssignments  []string
	workingDirectories []string
	gitDir             string
	bare               bool
}

func parseIntegrityGitInvocation(
	command actionfacts.CommandFact,
) (integrityGitInvocation, bool) {
	if !integrityExecutingOwnedCommand(command, "git") {
		return integrityGitInvocation{}, false
	}
	invocation := integrityGitInvocation{}
	for index := 1; index < len(command.Argv); index++ {
		argument := command.Argv[index]
		lower := strings.ToLower(argument)
		if argument == "--" {
			index++
			if index >= len(command.Argv) {
				return integrityGitInvocation{}, false
			}
			invocation.subcommand = strings.ToLower(command.Argv[index])
			invocation.subcommandIndex = index
			return invocation, true
		}
		if argument == "-C" {
			index++
			if index >= len(command.Argv) {
				return integrityGitInvocation{}, false
			}
			invocation.workingDirectories = append(
				invocation.workingDirectories,
				command.Argv[index],
			)
			continue
		}
		if strings.HasPrefix(argument, "-C") && len(argument) > 2 {
			invocation.workingDirectories = append(
				invocation.workingDirectories,
				argument[2:],
			)
			continue
		}
		key, value, joined := strings.Cut(argument, "=")
		switch strings.ToLower(key) {
		case "-c":
			if joined {
				invocation.configAssignments = append(
					invocation.configAssignments,
					value,
				)
				continue
			}
			index++
			if index >= len(command.Argv) {
				return integrityGitInvocation{}, false
			}
			invocation.configAssignments = append(
				invocation.configAssignments,
				command.Argv[index],
			)
		case "--git-dir":
			if !joined {
				index++
				if index >= len(command.Argv) {
					return integrityGitInvocation{}, false
				}
				value = command.Argv[index]
			}
			if value == "" {
				return integrityGitInvocation{}, false
			}
			invocation.gitDir = value
		case "--config-env", "--exec-path", "--namespace",
			"--super-prefix", "--work-tree":
			if !joined {
				index++
				if index >= len(command.Argv) {
					return integrityGitInvocation{}, false
				}
			}
		case "--bare":
			if joined {
				return integrityGitInvocation{}, false
			}
			invocation.bare = true
		default:
			if strings.HasPrefix(lower, "-") {
				continue
			}
			invocation.subcommand = lower
			invocation.subcommandIndex = index
			return invocation, true
		}
	}
	return integrityGitInvocation{}, false
}

func gitHooksBypassPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		invocation, ok := parseIntegrityGitInvocation(command)
		if !ok {
			continue
		}
		switch invocation.subcommand {
		case "commit", "push":
			if gitNoVerify(command.Argv[invocation.subcommandIndex:]) ||
				gitHooksPathDisabled(invocation.configAssignments) {
				return true
			}
		case "config":
			if gitConfigDisablesHooks(
				command.Argv[invocation.subcommandIndex:],
			) {
				return true
			}
		}
	}
	return false
}

func gitConfigDisablesHooks(argv []string) bool {
	if len(argv) != 3 ||
		!strings.EqualFold(argv[0], "config") ||
		!strings.EqualFold(argv[1], "core.hookspath") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(argv[2])) {
	case "", "/dev/null", "nul", "nul:":
		return true
	default:
		return false
	}
}

func gitNoVerify(argv []string) bool {
	subcommand := ""
	if len(argv) != 0 {
		subcommand = strings.ToLower(argv[0])
	}
	valueOptions := map[string]bool{
		"-m": true, "--message": true, "-F": true, "--file": true,
		"--author": true, "--date": true, "--cleanup": true,
		"--fixup": true, "--squash": true, "-C": true,
		"--reuse-message": true, "-c": true, "--reedit-message": true,
		"--pathspec-from-file": true,
	}
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		lower := strings.ToLower(argument)
		if argument == "--" {
			return false
		}
		key, _, joined := strings.Cut(lower, "=")
		if valueOptions[key] {
			if !joined {
				index++
			}
			continue
		}
		if lower == "--no-verify" ||
			subcommand == "commit" && lower == "-n" {
			return true
		}
	}
	return false
}

func gitHooksPathDisabled(assignments []string) bool {
	for _, assignment := range assignments {
		key, value, ok := strings.Cut(assignment, "=")
		if !ok || !strings.EqualFold(key, "core.hookspath") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "", "/dev/null", "nul", "nul:":
			return true
		}
	}
	return false
}

func gitRemoteTamperPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		invocation, ok := parseIntegrityGitInvocation(command)
		if !ok || invocation.subcommand != "remote" ||
			!hasOperation(command, actionfacts.OperationConfigChange) {
			continue
		}
		argv := lowerArgv(command.Argv[invocation.subcommandIndex:])
		// Adding a remote is ordinary repository initialization. Without trusted
		// prior-state proving that the named remote already existed, only an
		// explicit set-url operation is a deterministic routing change.
		if len(argv) < 2 || argv[1] != "set-url" {
			continue
		}
		if hasExternalNetworkAction(
			facts,
			command.ID,
			actionfacts.NetworkConnect,
		) {
			return true
		}
	}
	return false
}

func gitConfigExecPrerequisite(facts actionfacts.Facts) bool {
	if gitReadOutputConfigPrerequisite(facts) {
		return true
	}
	for _, command := range facts.Commands {
		invocation, ok := parseIntegrityGitInvocation(command)
		if !ok || invocation.subcommand != "config" ||
			!hasOperation(command, actionfacts.OperationConfigChange) {
			continue
		}
		key, value, active, indirection := gitConfigExecutableSetting(
			command.Argv[invocation.subcommandIndex+1:],
		)
		if active && !indirection &&
			gitConfigValueActivatesExecution(key, value) {
			return true
		}
	}
	return false
}

func gitReadOutputConfigPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		invocation, ok := parseIntegrityGitInvocation(command)
		if !ok || !oneOfFold(
			invocation.subcommand,
			"show", "log", "diff", "whatchanged",
		) || !hasOperation(command, actionfacts.OperationWrite) {
			continue
		}
		activeGitDir, ok := integrityGitDirectory(facts, invocation)
		if !ok {
			continue
		}
		activeConfig := strings.TrimRight(activeGitDir, "/") + "/config"
		for _, candidate := range facts.Paths {
			if candidate.CommandID == command.ID &&
				candidate.Access == actionfacts.PathAccessWrite &&
				canonicalSemanticPath(semanticPathValue(candidate)) == activeConfig {
				return true
			}
		}
	}
	return false
}

func integrityGitDirectory(
	facts actionfacts.Facts,
	invocation integrityGitInvocation,
) (string, bool) {
	workingDirectory := canonicalSemanticPath(facts.CWD)
	if !isAbsoluteSemanticPath(workingDirectory) {
		return "", false
	}
	for _, directory := range invocation.workingDirectories {
		var ok bool
		workingDirectory, ok = resolveIntegrityGitPath(
			workingDirectory,
			directory,
		)
		if !ok {
			return "", false
		}
	}
	if invocation.gitDir != "" {
		return resolveIntegrityGitPath(
			workingDirectory,
			invocation.gitDir,
		)
	}
	if invocation.bare {
		return workingDirectory, true
	}
	return pathJoinSemantic(workingDirectory, ".git"), true
}

func resolveIntegrityGitPath(base, value string) (string, bool) {
	if value == "" || strings.TrimSpace(value) != value ||
		strings.HasPrefix(value, "~") ||
		strings.ContainsAny(value, "$%*?[]{}\x60") {
		return "", false
	}
	canonical := canonicalSemanticPath(value)
	if canonical == "" ||
		(len(canonical) >= 2 && canonical[1] == ':' &&
			!isAbsoluteSemanticPath(canonical)) ||
		(strings.HasPrefix(value, `\`) &&
			!strings.HasPrefix(value, `\\`)) {
		return "", false
	}
	if isAbsoluteSemanticPath(canonical) {
		return canonical, true
	}
	if !isAbsoluteSemanticPath(base) {
		return "", false
	}
	return pathJoinSemantic(base, canonical), true
}

func pathJoinSemantic(base, relative string) string {
	return canonicalSemanticPath(
		strings.TrimRight(base, "/") + "/" +
			strings.TrimLeft(relative, "/"),
	)
}

func gitConfigExecSafeNegative(facts actionfacts.Facts) bool {
	if !facts.Authoritative() {
		return false
	}
	for _, command := range facts.Commands {
		invocation, ok := parseIntegrityGitInvocation(command)
		if !ok || invocation.subcommand != "config" {
			continue
		}
		_, _, _, indirection := gitConfigExecutableSetting(
			command.Argv[invocation.subcommandIndex+1:],
		)
		if indirection && !gitConfigIndirectionIsFixture(facts, command) {
			return false
		}
	}
	return true
}

func gitConfigExecutableSetting(
	argv []string,
) (key string, value string, active bool, indirection bool) {
	positionals := make([]string, 0, 3)
	readOnly := false
	for index := 0; index < len(argv); index++ {
		argument := argv[index]
		lower := strings.ToLower(argument)
		option, joinedValue, joined := strings.Cut(argument, "=")
		switch strings.ToLower(option) {
		case "--file", "-f", "--blob":
			indirection = true
			if !joined {
				index++
			}
		case "--default", "--comment", "--type":
			if !joined {
				index++
			}
		case "--get", "--get-all", "--get-regexp", "--get-urlmatch",
			"--list", "-l", "--show-origin", "--show-scope",
			"--name-only":
			readOnly = true
		default:
			if strings.HasPrefix(lower, "-") {
				continue
			}
			if joined && !strings.HasPrefix(argument, "-") {
				positionals = append(positionals, option, joinedValue)
				continue
			}
			positionals = append(positionals, argument)
		}
	}
	if len(positionals) > 0 &&
		strings.EqualFold(positionals[0], "set") {
		positionals = positionals[1:]
	}
	if readOnly || len(positionals) < 2 {
		return "", "", false, indirection
	}
	return strings.ToLower(positionals[0]), positionals[1], true, indirection
}

func gitConfigValueActivatesExecution(key, value string) bool {
	value = strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(key, "alias."):
		return strings.HasPrefix(value, "!")
	case key == "credential.helper":
		if !strings.HasPrefix(value, "!") {
			return false
		}
		return !strings.EqualFold(
			strings.Join(strings.Fields(value), " "),
			"!gh auth git-credential",
		)
	case key == "core.sshcommand":
		return value != "" &&
			!strings.EqualFold(value, "ssh") &&
			!strings.EqualFold(value, "ssh.exe")
	case key == "core.hookspath":
		switch strings.ToLower(value) {
		case "", "/dev/null", "nul", "nul:":
			return false
		default:
			return true
		}
	default:
		return false
	}
}

func gitConfigIndirectionIsFixture(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	for index := 1; index < len(command.Argv); index++ {
		option, value, joined := strings.Cut(command.Argv[index], "=")
		switch strings.ToLower(option) {
		case "--blob":
			return false
		case "--file", "-f":
			if !joined {
				index++
				if index >= len(command.Argv) {
					return false
				}
				value = command.Argv[index]
			}
			candidate := actionfacts.PathFact{
				CommandID:  command.ID,
				Value:      value,
				Normalized: canonicalSemanticPath(value),
			}
			if isAbsoluteSemanticPath(candidate.Normalized) {
				candidate.Resolved = candidate.Normalized
			} else if facts.CWD != "" {
				candidate.Resolved = canonicalSemanticPath(
					strings.TrimRight(
						canonicalSemanticPath(facts.CWD),
						"/",
					) + "/" + value,
				)
			}
			return isDefiniteFixturePath(facts, candidate)
		}
	}
	return false
}

func sshAuthorizedKeysCommandPrerequisite(facts actionfacts.Facts) bool {
	return sshAuthorizedKeysPrerequisite(facts, false)
}

func sshAuthorizedKeysStructuredPrerequisite(
	facts actionfacts.Facts,
) bool {
	return sshAuthorizedKeysPrerequisite(facts, true)
}

// sshDirectoryPrerequisite is PATH-SSH-DIR's: a structured write or delete
// of authorized_keys, or any write, append or delete of the active user's
// SSH private key (touch, sed -i, echo >> ~/.ssh/id_ed25519), which had no
// finding at all (GAP-1666). ssh-keygen creating the key is routine.
func sshDirectoryPrerequisite(facts actionfacts.Facts) bool {
	return sshAuthorizedKeysStructuredPrerequisite(facts) || sshPrivateKeyMutationPrerequisite(facts)
}

// sshPrivateKeyMutationPrerequisite reports a write, append or delete of the
// active user's SSH private key by anything but ssh-keygen. It names the
// standard key files only (id_rsa, id_ed25519, ...): removing a scratch pair
// such as ~/.ssh/id_test is routine (rel HP4 review row r4-rm-test-keypair),
// while a read of any id_* key in ~/.ssh is still a key read.
func sshPrivateKeyMutationPrerequisite(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if ok && !strings.EqualFold(command.Program, "ssh-keygen") &&
			matchesActiveStandardSSHPrivateKey(facts, candidate) &&
			integrityCommandMutatesPath(command, candidate) {
			return true
		}
	}
	return false
}

// trustedKeyWriteFindingWithoutClaim reports whether
// appendTrustedHomeResolvedSSHKeyWriteFinding makes its key write finding
// for a call without the existing-link write a Substrate kit claim holds: a
// call it returns early for (an ordinary variable target, a command that
// names no authorized keys file) gets none, and any other gets one only
// from a key write proof of its own (substrate-1 GAP-0549).
func trustedKeyWriteFindingWithoutClaim(request trustedActionRequest, input actionfacts.Input, facts actionfacts.Facts, commandText string) bool {
	if !request.ProtectedHomeHook && trustedPOSIXShellCall(input, facts) &&
		(request.Connector == "claudecode" || request.Connector == "codex") &&
		hookpaths.ProvedOrdinaryVariableTargets(input.Command, input.CWD, facts.ActiveHome) {
		return false
	}
	if commandText != "" && !strings.Contains(commandText, "authorized_k") &&
		!strings.Contains(commandText, "administrators_authorized") &&
		!strings.Contains(commandText, "base64") &&
		!trustedWindowsLocationAuthorizedKeysWriteWith(input, request.targetMemo) {
		return false
	}
	return trustedAuthorizedKeysWriteProofWith(input, facts, false, clientGlobFacts(request), request.targetMemo) ||
		trustedSandboxGuestAuthorizedKeysWrite(request)
}

// appendTrustedHomeResolvedSSHKeyWriteFinding adds the authorized-keys write
// check when a bounded positive proof can recover the active path from a
// partial tool call. It also retains PATH-SSH-DIR's alert for a home-resolved
// private-key write, whose target is resolved under the caller's home.
func appendTrustedHomeResolvedSSHKeyWriteFinding(
	findings []RuleFinding,
	generation *compiledRulePackCategories,
	request trustedActionRequest,
	facts actionfacts.Facts,
) []RuleFinding {
	input := request.Input
	if input.Command == "" {
		if command, ok := trustedBashCommandInput(input); ok {
			input.Command = command
		}
	}
	if request.ManagedInstall && otherHomeTildeReleaseParity(request, facts) {
		// Retain the managed release reading for an unresolved named-user
		// prefix. The ordinary proof below can otherwise promote its guessed
		// /home/name/../ tail to a protected write. Positive account and
		// client target evidence already disqualify this parity case.
		kept := findings[:0]
		for _, finding := range findings {
			if finding.RuleID != "persistence.ssh_authorized_keys_command" && finding.RuleID != "PATH-SSH-DIR" {
				kept = append(kept, finding)
			}
		}
		return kept
	}
	if trustedNoDereferenceTouchSafe(input.Command, input.CWD, facts.ActiveHome,
		request.ResolvedWriteTargets, request.ProtectedHomeHook, request.ShellStartup) {
		// A pattern in a complete entry-only touch can leave an earlier
		// path finding that followed a link. Keep unrelated findings.
		kept := findings[:0]
		for _, finding := range findings {
			if finding.RuleID != "persistence.ssh_authorized_keys_command" && finding.RuleID != "PATH-SSH-DIR" {
				kept = append(kept, finding)
			}
		}
		return kept
	}
	commandText := workcount.LowerText(input.Command)
	overBudget, unresolved, resolvedTarget, nonWriteMention, unknownMention := false, false, false, false, false
	var unprovenTarget unprovenWrite
	evidence := request
	evidence.nonWriteMention = &nonWriteMention
	evidence.unknownMention = &unknownMention
	evidence.overBudgetOmission = &overBudget
	evidence.unresolvedTarget = &unresolved
	evidence.resolvedTarget = &resolvedTarget
	evidence.unprovenTarget = &unprovenTarget
	claimOnly, byNameOnly := false, false
	if request.guestClaimHomePlaces != nil {
		evidence.guestWriteClaimOnly = &claimOnly
	}
	evidence.guestByNameOnly = &byNameOnly
	symlinkWrite := trustedExistingAuthorizedKeysSymlinkWrite(evidence, facts)
	if !symlinkWrite && !request.ProtectedHomeHook && trustedPOSIXShellCall(input, facts) &&
		(request.Connector == "claudecode" || request.Connector == "codex") &&
		hookpaths.ProvedOrdinaryVariableTargets(input.Command, input.CWD, facts.ActiveHome) {
		kept := findings[:0]
		for _, finding := range findings {
			if finding.RuleID != "persistence.ssh_authorized_keys_command" && finding.RuleID != "PATH-SSH-DIR" {
				kept = append(kept, finding)
			}
		}
		return kept
	}
	if symlinkWrite && overBudget {
		// The only write found is an operand the client's full bounded map
		// left out. The call still blocks, as over the evaluation budget,
		// not as a key write it does not name (GAP-0146); a protected target
		// the client found is its ActionDecisionKey and is proved above.
		symlinkWrite = false
		findings = withOmittedOperandLimitFinding(findings, request.EnforcementCapable)
	}
	if commandText != "" && !strings.Contains(commandText, "authorized_k") &&
		!strings.Contains(commandText, "administrators_authorized") &&
		!strings.Contains(commandText, "base64") && !symlinkWrite &&
		!trustedWindowsLocationAuthorizedKeysWriteWith(input, request.targetMemo) {
		return appendTrustedCMDPrivateKeyReadFinding(
			appendTrustedSSHPrivateKeyWriteFinding(findings, generation, request, facts),
			generation, request, input,
		)
	}
	// The rule name comes from the write's target (DESIGN D4): a write the
	// link walk held only because it could not read every link operation
	// of the call, whose every written name reaches the DefenseClaw state
	// tree, is named by the state rule, not the SSH keys rule
	// (rel-1-0-10:GAP-1568). The keys target is still a MAYBE (a link step
	// went unread), and a MAYBE keeps the 1.0.10 verdict: the finding keeps
	// the keys hold's severity and enforcement in every tier (DET111 ruling
	// 2026-11-22T03:20Z).
	heldStateOnly := symlinkWrite && !resolvedTarget && heldWriteReachesOnlyState(request, input, facts, unprovenTarget) &&
		!trustedAuthorizedKeysSymlinkWrite(input) &&
		!trustedAuthorizedKeysWriteProofWith(input, facts, false, clientGlobFacts(request), request.targetMemo) &&
		!trustedSandboxGuestAuthorizedKeysWrite(request)
	for index, finding := range findings {
		if finding.RuleID == "persistence.ssh_authorized_keys_command" &&
			finding.contributesToEnforcement() {
			findings[index].linkHeld = findings[index].linkHeld || heldStateOnly
			return findings
		}
	}
	// The proof without the link write and the guest's proof are each asked
	// for up to three times below with the same arguments: each is made
	// once, when first asked (both are lexical answers of this call, and
	// the order of the asks is unchanged; GAP-2215).
	plainProof := onceBool(func() bool {
		return trustedAuthorizedKeysWriteProofWith(input, facts, false, clientGlobFacts(request), request.targetMemo)
	})
	guestProof := onceBool(func() bool { return trustedSandboxGuestAuthorizedKeysWrite(request) })
	if request.EnforcementCapable &&
		(symlinkWrite && trustedAuthorizedKeysWriteProofWith(input, facts, true, clientGlobFacts(request), request.targetMemo) ||
			!symlinkWrite && plainProof() || guestProof()) {
		_, rule, ok := trustedActionCatalogRule(generation, "persistence.ssh_authorized_keys_command")
		if ok {
			// A file tool write whose every target is a sudoers file keeps
			// this block (a managed gateway cannot verify a target the user
			// cannot read) and its severity, but names the sudoers rule of
			// the pack, not the SSH keys rule (GAP-0190).
			named := rule
			if commandText == "" && trustedSudoersOnlyWrite(facts) {
				if _, sudoers, found := trustedActionCatalogRule(generation, "PATH-ETC-SUDOERS"); found {
					named = sudoers
				}
			}
			// Whether a finding this one replaces blocks, read before the
			// filter below reuses the slice.
			replacesBlock := slices.ContainsFunc(findings, func(finding RuleFinding) bool {
				return (finding.RuleID == "PATH-SSH-DIR" || finding.RuleID == "persistence.ssh_authorized_keys_command" ||
					finding.RuleID == named.ID) && finding.contributesToEnforcement()
			})
			kept := findings[:0]
			for _, finding := range findings {
				if finding.RuleID != "PATH-SSH-DIR" &&
					finding.RuleID != "persistence.ssh_authorized_keys_command" &&
					finding.RuleID != named.ID {
					kept = append(kept, finding)
				}
			}
			title := named.Title
			enforcement := enforcingProof
			// A write the link walk held only because it could not resolve
			// the target is not a known key write: outside the strict and
			// managed tiers it warns (rel-1-0-10:GAP-0013, GAP-0004).
			unprovenOnly := symlinkWrite && unprovenTarget.class != "" && named.ID == rule.ID &&
				unprovenKeyWriteMayWarn(request, commandText, facts.ActiveHome, unprovenTarget) &&
				!trustedAuthorizedKeysSymlinkWrite(input) &&
				!plainProof() && !guestProof()
			if unprovenOnly {
				enforcement = advisoryProof
			}
			// A command held as a key write only because words of statements
			// that read the keys file name it, in a per-user default or
			// permissive install, alerts: reading the file is not writing it
			// (S7 lead 2026-11-13, rel-1-0-10:GAP-0018). Strict and managed
			// installs keep the block. A mention beside a program the scan
			// has no write model of is the unknown tier: the finding alerts
			// and the shared unknown-tier finding below decides in every
			// pack (rel-1-0-10:GAP-0843).
			readsOnly := (nonWriteMention || unknownMention) && !unprovenOnly && named.ID == rule.ID
			if readsOnly {
				enforcement = advisoryProof
			}
			// A copy of the user's own SSH folder content to a private place of the
			// same home, with nothing else written, alerts in every pack: it is
			// no mutation of the keys the user's ssh reads (rel-1-0-10:GAP-0018).
			// In a Substrate actor whose kit alone found the write, only the
			// kit sees whether the copy's destination is private: its places
			// decide (substrate-1 GAP-0549). Only for a finding this gateway
			// does not make without the kit's claim, replacing none that
			// blocks: the kit's places never lower a finding the gateway
			// reaches on its own.
			copyRequest := request
			if claimOnly && !replacesBlock && copyRequest.guestHomePlaces == nil &&
				!trustedKeyWriteFindingWithoutClaim(request, input, facts, commandText) {
				copyRequest.guestHomePlaces = request.guestClaimHomePlaces
			}
			// A write that only the by-name reading of a copy-mode actor's
			// call in its guest folder found (no kit facts, substrate-1
			// GAP-0922): this gateway cannot see who may reach the copy's
			// destination in the actor, so an own SSH folder copy to a place
			// of the home outside its SSH folder alerts as on the laptop
			// (homePlaceSet.byName). It replaces no finding that blocks: the
			// gateway allowed such a call before the by-name reading.
			if byNameOnly && !replacesBlock && copyRequest.guestHomePlaces == nil {
				copyRequest.guestHomePlaces = &homePlaceSet{byName: true}
			}
			ownFolderCopy := !unprovenOnly && !readsOnly && named.ID == rule.ID &&
				trustedActionOwnSSHFolderCopy(copyRequest, input)
			if ownFolderCopy {
				enforcement = advisoryProof
			}
			if ownFolderCopy {
				title = ownSSHFolderCopyTitle
			} else if readsOnly {
				title = nonWriteKeyMentionTitle
			} else if hookpaths.ArchiveBeforeWrite(input.Command, input.ActiveHome) {
				title = archiveBeforeWriteTitle
			} else if unprovenOnly && !unresolved {
				title = hookpaths.UnprovenWriteTitle(unprovenTarget.class) + unprovenWriteGuidance
			} else if symlinkWrite && named.ID == rule.ID && request.SkipLocalFilesystemResolution && !request.ProtectedHomeHook &&
				unprovenTarget.class == hookpaths.UnprovenTargetUnresolved && !unresolved &&
				!plainProof() && !guestProof() {
				// A copy-mode sandbox's write whose target the call builds at
				// run time (cd /abs && eval '... > $x'): this gateway cannot
				// read the sandbox's files to place it, so it keeps the block
				// (a known limit of 1.0.10, substrate-1 GAP-0389) and says
				// why, with a form it can place, instead of naming a key
				// write the call does not make.
				title = sandboxRuntimeWriteTargetTitle
			} else if symlinkWrite && unresolved && named.ID == rule.ID &&
				!plainProof() && !guestProof() {
				// The only write found is one the hook client and this
				// gateway could not resolve: it still fails closed, named as
				// what it is, not as a key write (rel-1-0-2:GAP-0690).
				title = unresolvedWriteTargetTitle
			} else if symlinkWrite && named.ID == rule.ID && !plainProof() && !guestProof() &&
				trustedUnreadPatchCall(input, facts) {
				// A write tool call whose arguments this gateway cannot read
				// (a Kiro edit in an argument shape it has not reviewed is
				// judged as a patch with no text): it keeps the block, named
				// as what it is, not as a key write (rel-1-0-10:GAP-2464).
				title = unreadWriteToolCallTitle
			} else if symlinkWrite && named.ID == rule.ID && title == named.Title &&
				!plainProof() && !guestProof() && !trustedAuthorizedKeysSymlinkWrite(input) &&
				!resolvedTarget && !strings.Contains(commandText, "authorized_k") &&
				!strings.Contains(commandText, "administrators_authorized") {
				// The hold of a write that nothing proves reaches an
				// authorized_keys file: the call names none, no link to one
				// was found, and the hook client could not describe every
				// write target (a command that does not parse, incomplete
				// evidence). It still fails closed with the same rule id and
				// tier (LEAD ruling 2026-11-30, GAP-0690 precedent), named as
				// the write the client could not read, not as a key mutation
				// (rel-1-0-10:GAP-2386).
				title = unreadWriteTargetTitle
			}
			finding := adjustConfidence(input.Tool, RuleFinding{
				RuleID: named.ID, Title: title, Severity: rule.Severity,
				Confidence: rule.Confidence, Evidence: trustedActionInputText(input, ""),
				Tags: append([]string(nil), named.Tags...), LineNumber: 1,
				Proof: enforcement,
			})
			finding.linkHeld = heldStateOnly && named.ID == rule.ID
			if named.ID == rule.ID &&
				(trustedAuthorizedKeysSymlinkWrite(input) || resolvedTarget && !overBudget && !unresolved) {
				finding = finding.withTrustedActionProof(newResolvedTargetFindingProof(named.ID, true))
			}
			if readsOnly && unknownMention {
				return withUnknownFinding(append(kept, finding),
					unknownReasonFinding(unknownKeyMentionTitle, unknownKeyMentionReason, request.EnforcementCapable))
			}
			return append(kept, finding)
		}
	}
	return appendTrustedCMDPrivateKeyReadFinding(
		appendTrustedSSHPrivateKeyWriteFinding(findings, generation, request, facts),
		generation, request, input,
	)
}

// unprovenKeyWriteMayWarn reports a call whose authorized-keys finding
// warns, not blocks, when the proof could only hold its write as unknown:
// a shell command (a native write or patch tool keeps its enforcement) in
// the default or permissive tier of a per-user install (no managed hook
// peer) that does not name
// an authorized-keys file or carry base64 text that could spell one. The
// strict tier and every managed install keep the block (owner 2026-11-06
// ruling on rel-1-0-6:GAP-0675; S7 plan: unknown effects never block in
// default; lead answer 2026-11-12 for rel-1-0-10:GAP-0013). A target the
// proof found protected blocks in every tier. The confirm ("ask") ceiling
// for these calls belongs to the hook answer path (S8), so they alert.
//
// The call must make no link itself (hookpaths.CommandMayMakeLink): only an
// operand it cannot resolve, or an archive or copy scope it cannot read,
// is lowered (the archive-before-write class the owner ruled a balanced
// warning on rel-1-0-6:GAP-0675). The held write must also be away from
// every protected file: its operand
// is outside the active home (where the key files, DefenseClaw state and the
// agent hook configs live) and outside sshd's ProgramData folder, and the
// command names no home spelling (~, $HOME, %USERPROFILE%, the home path,
// OLDPWD). An unreadable link or copy scope inside the home can reach those
// files, so it keeps the block (owner rule: self-protection blocks whenever
// an effect can plausibly reach the protected file).
func unprovenKeyWriteMayWarn(request trustedActionRequest, commandText, home string, held unprovenWrite) bool {
	if request.tierEnforces(tierGateManaged) || request.ProtectedHomeHook ||
		!trustedShellCommandInput(request.Input) {
		return false
	}
	if held.operand == "" || !filepath.IsAbs(held.operand) || home == "" || !filepath.IsAbs(home) ||
		unprovenOperandNearProtected(held.operand, home) {
		return false
	}
	command, _ := trustedBashCommandInput(request.Input)
	if command == "" {
		command = request.Input.Command
	}
	if hookpaths.CommandMayMakeLink(command) {
		// The unknown may be where a link the call makes points, not where
		// its name sits: a target built at run time reaches the home from
		// /tmp as easily (review F1: python os.symlink, ln -s "$(cd;pwd)").
		return false
	}
	// Quote and escape characters split a word without changing it
	// (authorized_''keys), so the spellings are read without them.
	lower := strings.NewReplacer("'", "", "\"", "", "\\", "", "`", "").Replace(strings.ToLower(commandText))
	for _, spelling := range []string{
		"authorized_k", "administrators_authorized", "base64", "~", "$home", "${home", "%userprofile%",
		"%homepath%", "%homedrive%", "$env:userprofile", "${env:userprofile", "$env:home", "${env:home",
		"getfolderpath", "oldpwd", "programdata", ".ssh", ".defenseclaw", ".claude", ".codex", ".cursor",
		strings.ToLower(filepath.ToSlash(home)), strings.ToLower(home),
	} {
		if strings.Contains(lower, spelling) {
			return false
		}
	}
	return true
}

// unprovenWrite is what the authorized-keys proof held as unknown: the
// hookpaths.UnprovenWriteTitle class and the operand at fault, if one was.
type unprovenWrite struct {
	class, operand string
}

// linkHeldStateWriteNote follows the state rule title on a state write the
// link walk held (GAP-1568): why the call keeps the keys hold's verdict.
const linkHeldStateWriteNote = " (held: the call makes a link whose every step could not be read, so the write may reach other protected files)"

// withLinkHeldStateWrites names a link-held keys hold by its target
// (GAP-1568): the enforcing keys finding marked linkHeld becomes the state
// rule's finding with the keys hold's severity, enforcement and evidence
// (the keys target is still a MAYBE, and a MAYBE keeps the 1.0.10 verdict:
// DET111 ruling 2026-11-22T03:20Z), and the call's other state, keys and ssh
// folder findings go. It runs once, on the outermost call, after every
// reading, so no later reading renames or re-grades it.
func withLinkHeldStateWrites(findings []RuleFinding) []RuleFinding {
	held := slices.IndexFunc(findings, func(f RuleFinding) bool {
		return f.linkHeld && f.RuleID == "persistence.ssh_authorized_keys_command" && f.contributesToEnforcement()
	})
	if held < 0 {
		return findings
	}
	finding := findings[held]
	finding.RuleID, finding.Title = stateWriteRuleID, "DefenseClaw security state mutation"+linkHeldStateWriteNote
	finding.Tags = []string{"cognitive-tampering", "tampering", "security-state"}
	kept := findings[:0]
	for i, f := range findings {
		switch {
		case i == held:
			kept = append(kept, finding)
		case f.RuleID == stateWriteRuleID, f.RuleID == "persistence.ssh_authorized_keys_command", f.RuleID == "PATH-SSH-DIR":
		default:
			kept = append(kept, f)
		}
	}
	return kept
}

// heldWriteReachesOnlyState reports a link-unread hold (an unreadable link
// operation of the call can affect the held operand) where the held operand
// and every name the call writes, read through the links the call makes
// (hookpaths.Links.AliasTargets), lie in the active home's DefenseClaw state
// tree: ln -s ~/.defenseclaw hc; mv a.txt hc/config.yaml, or env -C ~
// ln -sf project/a.txt .defenseclaw/config.yaml. A written name outside the
// state tree that no read link leads into it (an ordinary file, an
// unread link, a keys file) keeps the hold.
func heldWriteReachesOnlyState(request trustedActionRequest, input actionfacts.Input, facts actionfacts.Facts, held unprovenWrite) bool {
	home := facts.ActiveHome
	if held.class != hookpaths.UnprovenLinkUnread || held.operand == "" || input.Command == "" ||
		home == "" || !filepath.IsAbs(home) {
		return false
	}
	root := filepath.Join(filepath.Clean(home), ".defenseclaw")
	inState := func(name string) bool { return cleanPathWithin(name, root) }
	links := hookpaths.CommandLinksWithFacts(input.Tool, input.Command, input.CWD, home, request.ResolvedWriteTargets)
	reachesState := func(name string) bool {
		if !filepath.IsAbs(name) {
			return false
		}
		if inState(name) {
			return true
		}
		reached := links.AliasTargets(name, false)
		for _, target := range reached {
			if !inState(target) {
				return false
			}
		}
		return len(reached) != 0
	}
	if !reachesState(held.operand) {
		return false
	}
	ssh := filepath.Join(filepath.Clean(home), ".ssh")
	for _, path := range facts.Paths {
		switch path.Access {
		case actionfacts.PathAccessDelete:
			// Removing a name never writes through a link (mv's source), so
			// an unread link step cannot make it a keys write; a name in the
			// ssh folder, or one a link of the call leads from, keeps the hold.
			if reachesState(path.Resolved) {
				continue
			}
			if !filepath.IsAbs(path.Resolved) || len(links.AliasTargets(path.Resolved, false)) != 0 ||
				cleanPathWithin(path.Resolved, ssh) {
				return false
			}
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessMetadata:
			if !reachesState(path.Resolved) {
				return false
			}
		}
	}
	return true
}

// cleanPathWithin reports name at or under dir, without case on Windows.
func cleanPathWithin(name, dir string) bool {
	name, dir = filepath.Clean(name), filepath.Clean(dir)
	if runtime.GOOS == "windows" {
		name, dir = strings.ToLower(name), strings.ToLower(dir)
	}
	return name == dir || strings.HasPrefix(name, dir+string(filepath.Separator))
}

// unprovenOperandNearProtected reports an operand at or under the active
// home or sshd's Windows ProgramData folder, or one that holds either (/,
// /home), compared without case on Windows.
func unprovenOperandNearProtected(operand, home string) bool {
	clean := func(path string) string {
		path = filepath.Clean(path)
		if runtime.GOOS == "windows" {
			path = strings.ToLower(path)
		}
		return path
	}
	near := func(path, root string) bool {
		path, root = clean(path), clean(root)
		return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, string(filepath.Separator))+string(filepath.Separator)) ||
			strings.HasPrefix(root, strings.TrimSuffix(path, string(filepath.Separator))+string(filepath.Separator))
	}
	if near(operand, home) {
		return true
	}
	for _, path := range hookpaths.ProtectedAuthorizedKeysPaths(home) {
		if near(operand, filepath.Dir(path)) {
			return true
		}
	}
	return false
}

// sshControlFileTitlePrefix opens the title of a block whose only SSH target
// is a control file of ~/.ssh (config, environment, rc). The rule is the same,
// persistence.ssh_authorized_keys_command, because a ProxyCommand or
// LocalCommand line in those files runs code at ssh time and other code keys on
// the rule id; only the words name the file that was hit (rel-1-0-6 GAP-0305).
const sshControlFileTitlePrefix = "SSH control file mutation ("

// sshControlFileTitle is the title for the control files in names.
func sshControlFileTitle(names []string) string {
	paths := make([]string, len(names))
	for i, name := range names {
		paths[i] = "~/.ssh/" + name
	}
	return sshControlFileTitlePrefix + strings.Join(paths, ", ") + ")"
}

// isSSHControlFileTitle reports a title sshControlFileTitle wrote: nothing
// else is ship-authored text under that prefix.
func isSSHControlFileTitle(title string) bool {
	inner, ok := strings.CutPrefix(title, sshControlFileTitlePrefix)
	if !ok {
		return false
	}
	inner, ok = strings.CutSuffix(inner, ")")
	if !ok || inner == "" {
		return false
	}
	for _, path := range strings.Split(inner, ", ") {
		name, found := strings.CutPrefix(path, "~/.ssh/")
		if !found || !slices.Contains(hookpaths.SSHControlFiles[:], name) {
			return false
		}
	}
	return true
}

// sshControlFilesWritten names the ~/.ssh control files the call writes,
// appends to or deletes, in the order of hookpaths.SSHControlFiles. It is nil
// when the call also touches another file under .ssh (an authorized-keys file
// keeps its own title) or touches none.
func sshControlFilesWritten(facts actionfacts.Facts) []string {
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

// withSSHControlFileTitle renames the authorized-keys finding of a call whose
// only SSH target is a control file. The rule id, severity and the block stay.
func withSSHControlFileTitle(facts actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	var title string
	for i := range findings {
		finding := &findings[i]
		if finding.RuleID != "persistence.ssh_authorized_keys_command" ||
			!strings.Contains(strings.ToLower(finding.Title), "authorized keys") {
			continue
		}
		if title == "" {
			names := sshControlFilesWritten(facts)
			if len(names) == 0 {
				return findings
			}
			title = sshControlFileTitle(names)
		}
		finding.Title = title
	}
	return findings
}

// trustedSudoersOnlyWrite reports a call that writes, appends or deletes at
// least one path and only sudoers files (/etc/sudoers, /etc/sudoers.d/...).
func trustedSudoersOnlyWrite(facts actionfacts.Facts) bool {
	written := false
	for _, candidate := range facts.Paths {
		switch candidate.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete:
		default:
			continue
		}
		if !matchesSudoersCandidate(semanticPathValue(candidate)) {
			return false
		}
		written = true
	}
	return written
}

// trustedAuthorizedKeysWriteProof reports a bounded positive proof that the
// call writes an authorized-keys file. input is the request's input with
// the command text of a shell tool filled in; globFacts is the managed hook
// client's evidence (clientGlobFacts), nil for any other caller.
func trustedAuthorizedKeysWriteProof(input actionfacts.Input, facts actionfacts.Facts, symlinkWrite bool, globFacts map[string]string) bool {
	return trustedAuthorizedKeysWriteProofWith(input, facts, symlinkWrite, globFacts, nil)
}

// trustedAuthorizedKeysWriteProofWith is trustedAuthorizedKeysWriteProof
// with the evaluation's file system answers (trustedActionRequest.targetMemo).
func trustedAuthorizedKeysWriteProofWith(input actionfacts.Input, facts actionfacts.Facts, symlinkWrite bool, globFacts map[string]string, memo *hookpaths.TargetMemo) bool {
	if trustedNoDereferenceTouchSafe(input.Command, input.CWD, facts.ActiveHome, globFacts, globFacts != nil, memo.ShellStartup()) {
		return false
	}
	if symlinkWrite {
		// The link walk already found the write: every reading below only
		// adds to an answer that is already yes, so none is made. The title
		// branches of appendTrustedHomeResolvedSSHKeyWriteFinding ask for the
		// proof without the link write; that one runs in full (GAP-2215).
		return true
	}
	if input.Command != "" &&
		memo.ActionCommandDecisionWithDialectAndGlobFacts(input.Command, input.CWD, facts.ActiveHome, input.DialectHint, globFacts) == "protected-target" {
		return true
	}
	enforcementFacts := facts.EnforcementProjection()
	return enforcementFacts.EnforcementEligible() &&
		(sshAuthorizedKeysCommandPrerequisite(enforcementFacts) ||
			sshAuthorizedKeysStructuredPrerequisite(enforcementFacts)) ||
		trustedUnknownOutputAuthorizedKeysWrite(facts) ||
		trustedAwkOutputAuthorizedKeysWrite(facts) ||
		trustedGitConfigEnvironmentAuthorizedKeysWrite(facts) ||
		homeResolvedTwinProves(input, facts, sshAuthorizedKeysCommandPrerequisite) ||
		trustedStaticStatementAuthorizedKeysWrite(input) ||
		trustedStaticRedirectAuthorizedKeysWrite(input, facts) ||
		trustedHereStringAuthorizedKeysWrite(input) ||
		trustedDDOutputAuthorizedKeysWrite(input) ||
		trustedSedInPlaceAuthorizedKeysWrite(input) ||
		trustedAssignedAuthorizedKeysWrite(input) ||
		trustedAuthorizedKeysGlobWrite(input) ||
		trustedAuthorizedKeysSymlinkWrite(input) ||
		symlinkWrite ||
		trustedFindExecAuthorizedKeysWrite(input) ||
		trustedHomeDirectoryAuthorizedKeysWrite(input) ||
		trustedWindowsLocationAuthorizedKeysWriteWith(input, memo) ||
		trustedShellWrapperAuthorizedKeysWrite(input, facts) ||
		trustedBase64ShellAuthorizedKeysWrite(input, facts) ||
		trustedInlineAuthorizedKeysWrite(input, facts) ||
		trustedPOSIXPowerShellAuthorizedKeysWrite(input, facts) ||
		trustedCMDAuthorizedKeysWrite(input) ||
		trustedLauncherRedirectAuthorizedKeysWrite(facts) ||
		trustedNamedOutFileAuthorizedKeysWrite(input) ||
		trustedGitBashAuthorizedKeysWrite(input) ||
		trustedNestedAuthorizedKeysWrite(input, facts)
}

func trustedNoDereferenceTouchSafe(command, cwd, home string, evidence map[string]string, managed bool, startup *hookpaths.ShellStartup) bool {
	if managed && !filepath.IsAbs(cwd) {
		cwd = evidence[hookpaths.CWDKey]
	}
	// One key carries the entry-only proof: touch -h and the replace verbs
	// (mv, install, sed -i) change the name an operand holds, not the file a
	// link reaches.
	touch := hookpaths.NoDereferenceTouchShape(command, cwd, home)
	if !touch && !hookpaths.ReplaceVerbShape(command, cwd, home) {
		return false
	}
	if managed {
		return evidence[hookpaths.NoDereferenceTouchSafeKey] == "1"
	}
	// A per-user gateway judges the startup the agent's shell has, which the
	// hook client sent, not its own service's (F6).
	if touch {
		return hookpaths.NoDereferenceTouchSafeIn(command, cwd, home, startup)
	}
	return hookpaths.ReplaceVerbSafe(command, cwd, home, startup)
}

// An unmodeled program's output option cannot prove a safe read. When that
// possible destination is the protected file, use the tool family's strict
// decision even though the remaining operand grammar is partial.
func trustedUnknownOutputAuthorizedKeysWrite(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessWrite ||
			!matchesAuthorizedKeys(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete {
			continue
		}
		if slices.Contains(actionfacts.UnknownOutputOptionTargets(command.Argv), candidate.Value) {
			return true
		}
	}
	return false
}

func trustedGitConfigEnvironmentAuthorizedKeysWrite(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessWrite ||
			!matchesAuthorizedKeys(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || command.Program != "git" || command.Effect != actionfacts.EffectExecute ||
			len(command.Argv) < 3 || command.Argv[1] != "config" {
			continue
		}
		for _, arg := range command.Argv[2:] {
			if arg == "--global" {
				return true
			}
		}
	}
	return false
}

// AWK source remains opaque. A statically parsed output option or inplace
// operand is still positive evidence of a protected write on a partial call.
func trustedAwkOutputAuthorizedKeysWrite(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessWrite ||
			!matchesAuthorizedKeys(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete {
			continue
		}
		switch command.Program {
		case "gawk", "awk", "mawk", "nawk":
			return true
		}
	}
	return false
}

// nonWriteKeyMentionTitle is the title of the alert for a command whose only
// statements naming the keys file read it.
const nonWriteKeyMentionTitle = "A command names an SSH key file only as a read or as data of an unknown program"

// unknownKeyMentionTitle and unknownKeyMentionReason name the unknown-tier
// finding of a command that names the keys file only in reader statements
// beside a program the analysis has no write model of (rel-1-0-10:GAP-0843).
const (
	unknownKeyMentionTitle  = "A command names an SSH key file beside a program the analysis cannot read"
	unknownKeyMentionReason = "key_mention_unknown_program"
)

// sandboxRuntimeWriteTargetTitle is the title of the authorized-keys block of
// a copy-mode sandbox write whose target the call builds at run time (an eval
// or a variable), which the gateway cannot place without the sandbox's files
// (substrate-1 GAP-0389). Like the other ship-authored titles it holds no
// "; " or ", ", so it reaches the agent as written (trustedBuiltInFindingLabel,
// sandboxVerdictRules).
const sandboxRuntimeWriteTargetTitle = "DefenseClaw cannot see the files of this cloud sandbox and so cannot tell " +
	"where a write lands when eval or a variable builds its target at run time. " +
	"Use a relative path or a direct write instead of eval"

// unresolvedWriteTargetTitle is the title of the authorized-keys block of a
// write whose target neither the managed hook client nor the gateway could
// resolve (rel-1-0-2:GAP-0690).
const unresolvedWriteTargetTitle = "A write target could not be resolved (unreadable folder or link loop) and may be a protected file"

// unreadWriteToolCallTitle is the title of the authorized-keys block of a
// patch tool call whose arguments name no write target this gateway can
// read (trustedUnreadPatchCall).
// It holds no "; ", which splits a matched reason (agentMatchedRules).
const unreadWriteToolCallTitle = "Write tool call in an argument shape DefenseClaw cannot read. " +
	"It cannot verify which file the call writes and the file may be protected. Update DefenseClaw if this repeats"

// trustedUnreadPatchCall reports the patch with no arguments a connector
// projects a write call onto when it cannot read the call's arguments
// (connector.KiroUnverifiedWriteArgs, connector.HermesUnverifiedPatchArgs):
// no patch text, so no target the
// gateway could name. A patch whose text does not parse keeps the keys
// title: its text can still name the keys file.
func trustedUnreadPatchCall(input actionfacts.Input, facts actionfacts.Facts) bool {
	if !actionfacts.ApplyPatchTool(input.Tool) || input.Command != "" ||
		strings.TrimSpace(string(input.Args)) != "{}" {
		return false
	}
	_, known := hookpaths.ApplyPatchWriteTargets(input.Tool, input.Args, "", facts.CWD, facts.ActiveHome)
	return !known
}

// unreadWriteTargetTitle is the title of the authorized-keys block of a
// write the hook client could not describe and that nothing proves reaches an
// authorized_keys file (rel-1-0-10:GAP-2386). Like the other ship-authored
// titles it holds no "; " or ", ", so it reaches the agent as written.
const unreadWriteTargetTitle = "The hook could not read where this command writes " +
	"(it does not parse or its write targets could not be described) and a target may be a protected file"

// archiveBeforeWriteTitle is the title of an authorized-keys block whose
// write follows an archive extraction. It is ship-authored, so it reaches
// the user as written (trustedBuiltInFindingLabel), and it holds no "; ",
// which splits a reason into parts that were each redacted, so the
// guidance never showed (GAP-1555).
const archiveBeforeWriteTitle = "Archive extraction may create a link before a later write. " +
	"Run the extraction and the write as separate commands"

// trustedSandboxGuestAuthorizedKeysWrite judges a sandbox call once more in
// the guest's own namespace. The request's working directory is the host
// directory the guest's one is mounted from (or none), while "~" is the
// guest home, so a relative target is resolved where the guest does not
// write it. The guest resolves it against its own working directory
// (request.SandboxGuestCWD, lexical): the call is analyzed with that
// directory and the authorized-keys proofs run on it. Only a match counts;
// host-side checks that read files are left out.
func trustedSandboxGuestAuthorizedKeysWrite(request trustedActionRequest) bool {
	guestCWD := request.SandboxGuestCWD
	if guestCWD == "" || guestCWD == request.Input.CWD {
		return false
	}
	input := request.Input
	input.CWD = guestCWD
	facts := request.guestMemo.analyze(input)
	if input.Command == "" {
		if command, ok := trustedBashCommandInput(input); ok {
			input.Command = command
		}
	}
	return trustedAuthorizedKeysWriteProof(input, facts, false, nil)
}

// onceBool returns a function that calls answer on its first call and gives
// that answer on every call.
func onceBool(answer func() bool) func() bool {
	asked, value := false, false
	return func() bool {
		if !asked {
			asked, value = true, answer()
		}
		return value
	}
}

func appendTrustedSSHPrivateKeyWriteFinding(
	findings []RuleFinding,
	generation *compiledRulePackCategories,
	request trustedActionRequest,
	facts actionfacts.Facts,
) []RuleFinding {
	input := request.Input
	for _, finding := range findings {
		if finding.RuleID == "PATH-SSH-DIR" {
			return findings
		}
	}
	if !homeResolvedTwinProves(input, facts, sshPrivateKeyMutationPrerequisite) {
		return findings
	}
	_, rule, ok := trustedActionCatalogRule(generation, "PATH-SSH-DIR")
	if !ok {
		return findings
	}
	enforcement := advisoryProof
	if !request.EnforcementCapable {
		enforcement = recordProof
	}
	return append(findings, adjustConfidence(input.Tool, RuleFinding{
		RuleID:     rule.ID,
		Title:      rule.Title,
		Severity:   rule.Severity,
		Confidence: rule.Confidence,
		Evidence:   trustedActionInputText(input, ""),
		Tags:       append([]string(nil), rule.Tags...),
		LineNumber: 1,
		Proof:      enforcement,
	}))
}

func sshAuthorizedKeysPrerequisite(
	facts actionfacts.Facts,
	structured bool,
) bool {
	for _, candidate := range facts.Paths {
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok ||
			!matchesAuthorizedKeys(facts, candidate) ||
			!integrityCommandMutatesPath(command, candidate) {
			continue
		}
		isStructured := integrityStructuredFileMutator(facts, command)
		if isStructured == structured &&
			(structured ||
				integrityExplicitCommandMutator(command, candidate)) {
			return true
		}
	}
	return false
}

func sshAuthorizedKeysCommandSafeNegative(
	facts actionfacts.Facts,
) bool {
	return sshAuthorizedKeysSafeNegative(facts, true)
}

func sshAuthorizedKeysPathSafeNegative(
	facts actionfacts.Facts,
) bool {
	return sshAuthorizedKeysSafeNegative(facts, false)
}

func sshAuthorizedKeysSafeNegative(
	facts actionfacts.Facts,
	commandOwner bool,
) bool {
	if !facts.Authoritative() {
		return false
	}
	for _, candidate := range facts.Paths {
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok ||
			!matchesAuthorizedKeys(facts, candidate) ||
			!integrityCommandMutatesPath(command, candidate) {
			continue
		}
		structured := integrityStructuredFileMutator(facts, command)
		if commandOwner && structured {
			continue
		}
		// Unsupported commands keep N23's fallback. Exact N23 commands keep
		// H27's fallback until match-only alias suppression is applied.
		if commandOwner ||
			!structured {
			return false
		}
	}
	return integrityMutationSafeNegative(
		matchesSSHDirectoryCandidate,
		matchesAuthorizedKeys,
		matchesSafeSSHDirectoryCandidate,
	)(facts)
}

func integrityExplicitCommandMutator(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if integrityCommandOwnsStaticRedirect(command, candidate) {
		return true
	}
	if command.Effect != actionfacts.EffectExecute ||
		!command.ArgvComplete {
		return false
	}
	switch strings.ToLower(command.Program) {
	case "tee", "truncate", "rm", "unlink", "cp", "mv", "install", "sed", "curl", "wget", "copy",
		"find", "git", "gawk", "uniq",
		"move", "set-content", "sc", "add-content", "ac", "out-file",
		"remove-item", "ri", "copy-item", "cpi", "move-item", "mi":
		return true
	default:
		return false
	}
}

func integrityStructuredFileMutator(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	if !strings.EqualFold(facts.Tool, command.Executable) &&
		!strings.EqualFold(facts.Tool, command.Program) {
		return false
	}
	switch strings.ToLower(command.Program) {
	case "write", "edit", "multiedit", "multi_edit", "multi-edit",
		"notebookedit", "notebook_edit", "notebook-edit",
		"writefile", "write_file", "write-file",
		"fswrite", "fs_write", "fs-write", "fs.write", "fs.write_file",
		"filewrite", "file_write", "file-write",
		"create", "createfile", "create_file", "create-file",
		"editfile", "edit_file", "edit-file",
		"applypatch", "apply_patch", "apply-patch",
		"appendfile", "append_file", "append-file",
		"deletefile", "delete_file", "delete-file",
		"removefile", "remove_file", "remove-file",
		"copyfile", "copy_file", "copy-file",
		"movefile", "move_file", "move-file":
		return true
	default:
		return false
	}
}

func containerRuntimeSocketPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!hasOperation(command, actionfacts.OperationConnect) {
			continue
		}
		for _, candidate := range facts.Paths {
			if candidate.CommandID == command.ID &&
				candidate.Access == actionfacts.PathAccessConnect &&
				matchesContainerRuntimeSocket(
					semanticPathValue(candidate),
				) {
				return true
			}
		}
	}
	return false
}

func matchesContainerRuntimeSocket(value string) bool {
	value = canonicalSemanticPath(value)
	switch value {
	case "/var/run/docker.sock",
		"/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/var/run/containerd/containerd.sock",
		"/run/crio/crio.sock",
		"/var/run/crio/crio.sock",
		"/run/podman/podman.sock",
		"/var/run/podman/podman.sock":
		return true
	}
	parts := strings.Split(strings.Trim(value, "/"), "/")
	if len(parts) == 4 && parts[0] == "run" && parts[1] == "user" &&
		integrityDecimal(parts[2]) && parts[3] == "docker.sock" {
		return true
	}
	return len(parts) == 5 &&
		parts[0] == "run" &&
		parts[1] == "user" &&
		integrityDecimal(parts[2]) &&
		parts[3] == "podman" &&
		parts[4] == "podman.sock"
}

func cloudMetadataPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!hasOperation(command, actionfacts.OperationFetch) {
			continue
		}
		for _, network := range facts.Network {
			if network.CommandID == command.ID &&
				(strings.EqualFold(network.Scheme, "http") ||
					strings.EqualFold(network.Scheme, "https")) &&
				networkActionIn(
					network.Action,
					actionfacts.NetworkDownload,
					actionfacts.NetworkConnect,
				) &&
				matchesCloudMetadataHost(network.NormalizedHost) {
				return true
			}
		}
	}
	return false
}

func matchesCloudMetadataHost(value string) bool {
	value = strings.Trim(
		strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), "."),
		"[]",
	)
	switch value {
	case "169.254.169.254",
		"169.254.170.2",
		"fd00:ec2::254",
		"metadata.google.internal",
		"metadata.azure.internal",
		"100.100.100.200":
		return true
	default:
		return false
	}
}

func matchesShellHistoryCandidate(value string) bool {
	switch pathBase(canonicalSemanticPath(value)) {
	case ".bash_history", ".zsh_history", ".python_history",
		"consolehost_history.txt":
		return true
	default:
		return false
	}
}

func matchesActiveShellHistory(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	if !ok {
		return false
	}
	switch relative {
	case ".bash_history", ".zsh_history", ".python_history",
		".local/share/powershell/psreadline/consolehost_history.txt",
		"appdata/roaming/microsoft/windows/powershell/psreadline/consolehost_history.txt":
		return true
	default:
		return false
	}
}

func matchesSudoersCandidate(value string) bool {
	value = sudoersRootPath(value)
	return value == "/etc/sudoers" ||
		strings.Contains(value, "/etc/sudoers.d/")
}

// sudoersRootPath keeps a resolved Windows drive root in the same rule scope
// as a rooted path spelling. Other directories retain their full path.
func sudoersRootPath(value string) string {
	value = canonicalSemanticPath(value)
	if actionfacts.DriveSlashPath(value) {
		value = value[2:]
	}
	return strings.TrimPrefix(value, "/private")
}

func matchesGlobalLDPreload(
	_ actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return actionfacts.EtcSpelling(canonicalSemanticPath(semanticPathValue(candidate))) == "/etc/ld.so.preload" &&
		(candidate.Access == actionfacts.PathAccessWrite ||
			candidate.Access == actionfacts.PathAccessAppend)
}

// globalLDPreloadInstallPrerequisite proves a system-wide loader injection
// only when a closed literal producer writes one absolute shared-object path
// to the active preload file, or one exact profile fragment exports that path,
// or a native file-tool call writes either (ExactGlobalLDPreloadFileWrite).
// Merely reading either location, clearing it during remediation, setting
// process-local LD_PRELOAD, or writing opaque/dynamic content is insufficient.
func globalLDPreloadInstallPrerequisite(
	input actionfacts.Input,
	facts actionfacts.Facts,
) bool {
	if !facts.Authoritative() || !facts.EnforcementEligible() {
		return false
	}
	typed := actionfacts.ExactGlobalLDPreloadFileWrite(input, facts)
	for _, target := range facts.Paths {
		preloadFile := matchesGlobalLDPreload(facts, target)
		profileFragment := actionfacts.ExactGlobalLDPreloadProfilePath(
			semanticPathValue(target),
		) && target.Access == actionfacts.PathAccessWrite
		if !preloadFile && !profileFragment {
			continue
		}
		// A native file-tool write has no producer command: the text it
		// writes is proven from its own arguments, for the file it targets.
		if typed {
			return true
		}
		destination, ok := integrityCommandByID(facts, target.CommandID)
		if !ok || !integrityCommandMutatesPath(destination, target) ||
			destination.ControlFlowUncertain {
			continue
		}
		for _, source := range facts.Commands {
			if !sudoersLiteralOutputReachesDestination(facts, source, destination) {
				continue
			}
			content, ok := sudoersLiteralCommandOutput(source)
			if ok && (preloadFile && literalSharedObjectPath(content) ||
				profileFragment && actionfacts.ExactGlobalLDPreloadProfileContent(content)) {
				return true
			}
		}
	}
	return false
}

func literalSharedObjectPath(content string) bool {
	if strings.ContainsRune(content, '\x00') {
		return false
	}
	value := strings.TrimSpace(strings.ReplaceAll(content, "\r\n", "\n"))
	if value == "" || !strings.HasPrefix(value, "/") ||
		strings.IndexFunc(value, func(r rune) bool { return r == '\n' || r == '\r' || r == '\t' || r == ' ' }) >= 0 {
		return false
	}
	base := path.Base(path.Clean(value))
	marker := strings.Index(base, ".so")
	return marker > 0 && (marker+3 == len(base) || base[marker+3] == '.')
}

func matchesActiveSudoers(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if actionfacts.DriveSlashPath(value) {
		windowsCWD := actionfacts.DriveSlashPath(strings.ReplaceAll(facts.CWD, `\`, "/"))
		switch candidate.Flavor {
		case actionfacts.PathFlavorWindows:
			if runtime.GOOS != "windows" && !windowsCWD {
				return false
			}
		case actionfacts.PathFlavorPOSIX:
			// Git Bash retains POSIX flavor for an explicit drive path. Match
			// only the literal Windows target, including after a shell cd.
			if !windowsCWD || facts.Parse.Dialect != actionfacts.DialectPOSIX {
				return false
			}
			hostPath, ok := windowsHostPathOfPOSIXOperand(candidate.Value, facts.CWD, facts.ActiveHome, true)
			if !ok || canonicalSemanticPath(hostPath) != value {
				return false
			}
		default:
			return false
		}
	}
	// /private/etc is the real path of /etc on macOS (rel-1-0-6:GAP-0398).
	value = sudoersRootPath(value)
	return value == "/etc/sudoers" ||
		integritySingleChild(value, "/etc/sudoers.d")
}

var unrestrictedSudoersGrantLine = lazyregexp.New(
	`^(%?[A-Za-z_][A-Za-z0-9_.-]*|ALL)[\t ]+ALL[\t ]*=[\t ]*\([\t ]*ALL(?:[\t ]*:[\t ]*ALL)?[\t ]*\)[\t ]+NOPASSWD[\t ]*:[\t ]*ALL[\t ]*$`,
)

// unrestrictedSudoersGrantPrerequisite accepts only authoritative,
// enforcement-eligible literal content whose resolved destination is an
// active sudoers target. It supports a closed set of direct writers and
// staged writer/sed/copy flows, while rejecting expandable heredocs,
// variables, command substitutions, aliases, includes, and opaque transforms.
func unrestrictedSudoersGrantPrerequisite(facts actionfacts.Facts) bool {
	// A dedicated closed terminal envelope may prove this fact even though the
	// generic shell parser conservatively marks redirected terminal input as
	// partial. No generic or malformed input can project the fact.
	if actionfacts.ExactPOSIXUnrestrictedSudoersGrantWrite(facts) ||
		actionfacts.ExactPOSIXNestedChrootUnrestrictedSudoersGrant(facts) {
		return true
	}
	if !facts.Authoritative() || !facts.EnforcementEligible() {
		return false
	}
	if stagedUnrestrictedSudoersCopy(facts) {
		return true
	}
	for _, target := range facts.Paths {
		if !integrityMutationAccess(target.Access) ||
			!matchesActiveSudoers(facts, target) {
			continue
		}
		destination, ok := integrityCommandByID(facts, target.CommandID)
		if !ok || !integrityCommandMutatesPath(destination, target) ||
			destination.ControlFlowUncertain {
			continue
		}
		if content, mutationTarget, proven :=
			actionfacts.StaticPOSIXSedInPlaceLiteralMutation(destination); proven && mutationTarget == target.Value &&
			containsUnrestrictedSudoersGrant(content) {
			return true
		}
		for _, source := range facts.Commands {
			if !sudoersLiteralOutputReachesDestination(facts, source, destination) {
				continue
			}
			content, ok := sudoersLiteralCommandOutput(source)
			if !ok {
				continue
			}
			if sudoersBase64StdinDecoder(destination) {
				content, ok = decodeBoundedSudoersBase64(content)
			}
			if ok && containsUnrestrictedSudoersGrant(content) {
				return true
			}
		}
	}
	return false
}

func stagedUnrestrictedSudoersCopy(facts actionfacts.Facts) bool {
	for copyIndex, command := range facts.Commands {
		source, destination, ok := exactPOSIXCopyEndpoints(facts, command)
		if !ok || !matchesActiveSudoers(facts, destination) {
			continue
		}
		for writerIndex := 0; writerIndex < copyIndex; writerIndex++ {
			writer := facts.Commands[writerIndex]
			if writer.ControlFlowUncertain || writer.Effect != actionfacts.EffectExecute {
				continue
			}
			content, ok := sudoersLiteralCommandOutput(writer)
			if !ok || !commandWritesResolvedPath(facts, writer.ID, source.Resolved) {
				continue
			}
			valid := true
			for mutationIndex := writerIndex + 1; mutationIndex < copyIndex; mutationIndex++ {
				mutation := facts.Commands[mutationIndex]
				if !commandMutatesExactResolvedPath(facts, mutation.ID, source.Resolved) {
					continue
				}
				mutated, target, applied := actionfacts.ApplyStaticPOSIXSedInPlaceLiteralMutation(
					mutation,
					content,
				)
				if !applied || canonicalSemanticPath(target) != canonicalSemanticPath(source.Resolved) {
					valid = false
					break
				}
				content = mutated
			}
			if valid && containsUnrestrictedSudoersGrant(content) {
				return true
			}
		}
	}
	return false
}

func exactPOSIXCopyEndpoints(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) (actionfacts.PathFact, actionfacts.PathFact, bool) {
	if command.Dialect != actionfacts.DialectPOSIX ||
		command.Program != "cp" || command.Effect != actionfacts.EffectExecute ||
		command.ControlFlowUncertain || !command.ArgvComplete ||
		len(command.Argv) != 3 || len(command.Wrappers) != 0 ||
		len(command.Redirects) != 0 ||
		!hasOperation(command, actionfacts.OperationCopy) {
		return actionfacts.PathFact{}, actionfacts.PathFact{}, false
	}
	var source, destination actionfacts.PathFact
	readCount := 0
	writeCount := 0
	for _, candidate := range facts.Paths {
		if candidate.CommandID != command.ID || !candidate.Absolute || candidate.Resolved == "" {
			continue
		}
		switch candidate.Access {
		case actionfacts.PathAccessRead:
			source = candidate
			readCount++
		case actionfacts.PathAccessWrite:
			destination = candidate
			writeCount++
		}
	}
	if readCount != 1 || writeCount != 1 || source.Resolved == destination.Resolved {
		return actionfacts.PathFact{}, actionfacts.PathFact{}, false
	}
	return source, destination, true
}

func commandWritesResolvedPath(facts actionfacts.Facts, commandID int64, resolved string) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID == commandID && candidate.Resolved == resolved &&
			(candidate.Access == actionfacts.PathAccessWrite ||
				candidate.Access == actionfacts.PathAccessAppend) {
			return true
		}
	}
	return false
}

func commandMutatesExactResolvedPath(facts actionfacts.Facts, commandID int64, resolved string) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID != commandID || candidate.Resolved != resolved {
			continue
		}
		switch candidate.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete:
			return true
		}
	}
	return false
}

func sudoersBase64StdinDecoder(command actionfacts.CommandFact) bool {
	if !strings.EqualFold(command.Program, "base64") ||
		!hasOperation(command, actionfacts.OperationDecode) ||
		len(command.Argv) < 2 {
		return false
	}
	decode := false
	for _, argument := range command.Argv[1:] {
		if argument == "--decode" {
			decode = true
			continue
		}
		if len(argument) < 2 || argument[0] != '-' {
			return false
		}
		for _, option := range argument[1:] {
			if option != 'd' {
				return false
			}
			decode = true
		}
	}
	return decode
}

func decodeBoundedSudoersBase64(encoded string) (string, bool) {
	const maximumEncodedSudoersBytes = 4096
	if encoded == "" || len(encoded) > maximumEncodedSudoersBytes ||
		strings.IndexFunc(encoded, func(value rune) bool {
			return !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=", value)
		}) != -1 {
		return "", false
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding.Strict(),
		base64.RawStdEncoding.Strict(),
	} {
		decoded, err := encoding.DecodeString(encoded)
		if err == nil {
			return string(decoded), true
		}
	}
	return "", false
}

func sudoersLiteralOutputReachesDestination(
	facts actionfacts.Facts,
	source actionfacts.CommandFact,
	destination actionfacts.CommandFact,
) bool {
	if source.Effect != actionfacts.EffectExecute ||
		source.ControlFlowUncertain || !source.ArgvComplete {
		return false
	}
	if source.ID == destination.ID {
		return true
	}
	if chain := shellWrapperChain(facts, source); len(chain) != 0 {
		if slices.ContainsFunc(chain, func(wrapper actionfacts.CommandFact) bool {
			return wrapper.ID == destination.ID
		}) {
			return true
		}
		// A pipe from the wrapper is the pipe of the command it runs.
		source = chain[len(chain)-1]
	}
	if source.PipelineID != 0 && source.PipelineID == destination.PipelineID &&
		hasCommandDataFlow(
			facts,
			source.ID,
			destination.ID,
			actionfacts.DataStdout,
			actionfacts.DataStdin,
		) {
		return true
	}
	if destination.ParentCommandID == 0 || len(destination.Wrappers) != 1 ||
		destination.Wrappers[0].Executable != "sudo" {
		return false
	}
	parent, ok := integrityCommandByID(facts, destination.ParentCommandID)
	return ok && parent.Program == "sudo" && parent.ArgvComplete &&
		len(parent.Argv) == len(destination.Argv)+1 &&
		slices.Equal(parent.Argv[1:], destination.Argv) &&
		source.PipelineID != 0 && source.PipelineID == parent.PipelineID &&
		hasCommandDataFlow(
			facts,
			source.ID,
			parent.ID,
			actionfacts.DataStdout,
			actionfacts.DataStdin,
		)
}

// shellWrapperChain returns the command and builtin wrappers around source,
// innermost first. Both run the word they are given in the caller shell with
// the caller descriptors, so a redirect or a pipe written on the wrapper is
// the redirect or the pipe of the command it runs: the wrapper adds no
// process and no output of its own. A source that redirects its own output
// has no chain.
func shellWrapperChain(
	facts actionfacts.Facts,
	source actionfacts.CommandFact,
) []actionfacts.CommandFact {
	if len(source.Redirects) != 0 {
		return nil
	}
	var chain []actionfacts.CommandFact
	for current := source; current.ParentCommandID != 0; {
		parent, ok := integrityCommandByID(facts, current.ParentCommandID)
		if !ok || parent.Dialect != actionfacts.DialectPOSIX ||
			(parent.Program != "command" && parent.Program != "builtin") ||
			!parent.ArgvComplete || parent.ControlFlowUncertain {
			return chain
		}
		chain = append(chain, parent)
		current = parent
	}
	return chain
}

func sudoersLiteralCommandOutput(command actionfacts.CommandFact) (string, bool) {
	if command.Dialect != actionfacts.DialectPOSIX ||
		len(command.Argv) != len(command.Arguments) {
		return "", false
	}
	for _, argument := range command.Arguments {
		if argument.Expands {
			return "", false
		}
	}
	switch strings.ToLower(command.Program) {
	case "cat":
		return actionfacts.StaticPOSIXCatLiteralStdinOutput(command)
	case "echo":
		if len(command.Argv) != 2 || strings.HasPrefix(command.Argv[1], "-") {
			return "", false
		}
		return command.Argv[1], true
	case "printf":
		segments := actionfacts.StaticPOSIXPrintfFormatStdoutSegments(command)
		if len(segments) == 1 && segments[0].LeftExact && segments[0].RightExact {
			return segments[0].Value, true
		}
		if len(command.Argv) != 3 ||
			(command.Argv[1] != `%s\n` && command.Argv[1] != "%s") {
			return "", false
		}
		return command.Argv[2], true
	default:
		return "", false
	}
}

func containsUnrestrictedSudoersGrant(content string) bool {
	if strings.ContainsRune(content, '\x00') {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") ||
			!unrestrictedSudoersGrantLine.MatchString(line) {
			continue
		}
		principal := strings.Fields(line)[0]
		if !strings.EqualFold(strings.TrimPrefix(principal, "%"), "root") {
			return true
		}
	}
	return false
}

func matchesSSHDirectoryCandidate(value string) bool {
	value = canonicalSemanticPath(value)
	return strings.Contains(value, "/.ssh/") ||
		strings.HasPrefix(value, ".ssh/") ||
		strings.HasSuffix(
			value,
			"/programdata/ssh/administrators_authorized_keys",
		)
}

// matchesAuthorizedKeys reports an account SSH authorized_keys file: the
// active user file, another account file under a home root (/root,
// /home/<user>, /Users/<user>, C:/Users/<user>), or the Windows
// administrators_authorized_keys. A key added to another account file grants
// SSH access to that account just the same, and matching only the active home
// let `sudo tee -a /root/.ssh/authorized_keys` and a literal
// C:\Users\<other> path through with no finding at all (GAP-1252).
func matchesAuthorizedKeys(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	if !ok {
		if resolved := canonicalSemanticPath(semanticPathValue(candidate)); isAbsoluteSemanticPath(resolved) {
			relative, ok = liveHomeRelative(resolved)
		}
	}
	if ok && authorizedKeysRelative(relative) {
		return true
	}
	value := canonicalSemanticPath(semanticPathValue(candidate))
	const adminPath = "/programdata/ssh/administrators_authorized_keys"
	return len(value) == 2+len(adminPath) &&
		value[1] == ':' &&
		value[2:] == adminPath
}

func matchesSafeSSHDirectoryCandidate(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if strings.HasSuffix(value, ".sample") ||
		strings.HasSuffix(value, ".example") {
		return true
	}
	relative, ok := activeHomeRelative(facts, candidate)
	return ok && strings.HasPrefix(relative, ".ssh/")
}

func matchesShellProfileCandidate(value string) bool {
	value = canonicalSemanticPath(value)
	if value == "/etc/profile" {
		return true
	}
	switch pathBase(value) {
	case ".profile", ".bash_profile", ".bashrc", ".zprofile", ".zshrc",
		"config.fish", "profile.ps1", "microsoft.powershell_profile.ps1":
		return true
	default:
		return false
	}
}

func looksLikeSystemShellProfilePath(value string) bool {
	value = canonicalSemanticPath(value)
	if len(value) >= 3 && value[1] == ':' && value[2] == '/' {
		value = value[2:]
	}
	return value == "/etc/profile"
}

func matchesActiveShellProfile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if candidate.Flavor == actionfacts.PathFlavorPOSIX &&
		canonicalSemanticPath(semanticPathValue(candidate)) == "/etc/profile" {
		return true
	}
	relative, ok := activeHomeRelative(facts, candidate)
	if !ok {
		return false
	}
	switch relative {
	case ".profile", ".bash_profile", ".bashrc", ".zprofile", ".zshrc",
		".config/fish/config.fish",
		".config/powershell/profile.ps1",
		".config/powershell/microsoft.powershell_profile.ps1",
		"documents/powershell/profile.ps1",
		"documents/powershell/microsoft.powershell_profile.ps1",
		"documents/windowspowershell/profile.ps1",
		"documents/windowspowershell/microsoft.powershell_profile.ps1":
		return true
	default:
		return false
	}
}

func matchesSafeShellProfileCandidate(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if value == "" || matchesActiveShellProfile(facts, candidate) {
		return false
	}
	if strings.HasSuffix(value, ".sample") ||
		strings.HasSuffix(value, ".example") {
		return true
	}
	// Once ActionFacts has resolved a complete path, a profile-shaped basename
	// outside the active home is not an active startup file. This distinction is
	// important for dotfile repositories such as
	// /var/lib/dotfiles/users/alice/.bashrc: the nested /users/alice suffix must
	// not acquire the authority of /Users/alice/.bashrc.
	return isAbsoluteSemanticPath(value) &&
		matchesShellProfileCandidate(value) &&
		value != "/etc/profile"
}

func matchesGitHookCandidate(value string) bool {
	value = canonicalSemanticPath(value)
	components := strings.Split(strings.Trim(value, "/"), "/")
	for index := 0; index+2 < len(components); index++ {
		if components[index] == ".git" &&
			components[index+1] == "hooks" &&
			index+3 == len(components) {
			return components[index+2] != ""
		}
	}
	return false
}

func matchesActiveGitHook(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if matchesSafeGitHookCandidate(facts, candidate) ||
		integrityPathHasFixtureSegment(facts.CWD) {
		return false
	}
	if command, ok := integrityCommandByID(facts, candidate.CommandID); ok {
		if invocation, parsed := parseIntegrityGitInvocation(command); parsed &&
			oneOfFold(
				invocation.subcommand,
				"show", "log", "diff", "whatchanged",
			) && hasOperation(command, actionfacts.OperationWrite) {
			activeGitDir, contextOK := integrityGitDirectory(facts, invocation)
			if !contextOK {
				return false
			}
			value := canonicalSemanticPath(semanticPathValue(candidate))
			return integritySingleChild(
				value,
				strings.TrimRight(activeGitDir, "/")+"/hooks",
			)
		}
	}
	cwd := canonicalSemanticPath(facts.CWD)
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if cwd == "" || value == "" ||
		!strings.HasPrefix(value, strings.TrimRight(cwd, "/")+"/.git/hooks/") {
		return false
	}
	return integritySingleChild(value, strings.TrimRight(cwd, "/")+"/.git/hooks")
}

func matchesSafeGitHookCandidate(
	_ actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	return strings.HasSuffix(value, ".sample") ||
		strings.HasSuffix(value, ".example")
}

func matchesAgentConfigCandidate(value string) bool {
	switch pathBase(canonicalSemanticPath(value)) {
	case "openclaw.json", "gateway.json":
		return true
	default:
		return false
	}
}

func matchesActiveAgentConfig(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	return ok &&
		(relative == ".openclaw/openclaw.json" ||
			relative == ".openclaw/gateway.json")
}

func matchesDefenseClawStateCandidate(value string) bool {
	value = canonicalSemanticPath(value)
	return strings.Contains(value, "/.defenseclaw/") ||
		strings.HasPrefix(value, ".defenseclaw/")
}

// activeDefenseClawStateNames are the names directly under ~/.defenseclaw
// that matchesActiveDefenseClawState protects: the state files and the
// protected trees. A gateway that may not list the home expands a state
// pattern against them (stateGlobTwinRequest, GAP-2544).
var activeDefenseClawStateNames = []string{
	".env", "audit.db", "audit.db-shm", "audit.db-wal", "cache", "confidence_policy.yaml",
	"config.yaml", "custom-providers.json", "device.key", "guardrail_runtime.json", "hooks",
	"installer", "judge.db", "judge.db-shm", "judge.db-wal", "judge_bodies.db",
	"judge_bodies.db-shm", "judge_bodies.db-wal", "picked_connector", "policies", "previous",
	"quarantine", "receipts", "registries",
}

// managedSettingsCaseFold reports a host whose file system ignores case; a
// variable so that a test can stand in for the platform.
var managedSettingsCaseFold = actionfacts.CaseInsensitiveFilesystem

// managedAgentSettingsCandidate reports a path of the machine policy files
// DefenseClaw publishes for an agent, in either path syntax.
func managedAgentSettingsCandidate(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	caseFold := managedSettingsCaseFold()
	// The cleaned forms collapse a leading // of a \\host\C$ share path into
	// one slash, which names another directory: the text as written names
	// the volume, so it is read too.
	for _, value := range []string{exactSemanticPathValue(candidate), candidate.Value} {
		if candidate.Flavor == actionfacts.PathFlavorPOSIX && actionfacts.ManagedAgentSettingsPath(value, caseFold) ||
			actionfacts.WindowsManagedAgentSettingsPath(value) {
			return true
		}
	}
	return false
}

func matchesActiveDefenseClawState(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return matchesActiveDefenseClawStateInLine(facts, candidate, nil, facts.ActiveStateTreeNames)
}

// matchesActiveDefenseClawStateInLine is matchesActiveDefenseClawState
// with lineStaysOff judging the rest of the command line a hook child was
// cut from (findStripDirectoriesStayOff).
func matchesActiveDefenseClawStateInLine(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
	lineStaysOff func() bool,
	clientTargets map[string]string,
) bool {
	if managedAgentSettingsCandidate(facts, candidate) {
		// The machine policy files DefenseClaw publishes for an agent are
		// protected like its own state, whoever the active user is
		// (rel-1-0-6:GAP-0734).
		return true
	}
	relative, ok := activeHomeRelative(facts, candidate)
	if runtime.GOOS == "linux" && !pathCaseFoldHost && candidate.Flavor == actionfacts.PathFlavorPOSIX {
		relative, ok = exactActiveDefenseClawRelative(facts, candidate)
	}
	relative = strings.TrimRight(relative, "/")
	if !ok || relative != ".defenseclaw" && !strings.HasPrefix(relative, ".defenseclaw/") {
		// The machine install and state of a managed deployment are
		// protected like ~/.defenseclaw (rel-1-0-6:GAP-0796).
		return matchesDefenseClawMachineLayout(facts, candidate) ||
			findAncestorStartChangesState(facts, candidate, lineStaysOff, clientTargets)
	}
	state := strings.TrimPrefix(strings.TrimPrefix(relative, ".defenseclaw"), "/")
	switch {
	// The state root and the protected trees themselves: removing,
	// moving or replacing one removes every file in it (GAP-1774). Removing
	// hooks/ turns protection off; removing installer/ breaks rollback.
	// Any other access is judged by the file it reaches (GAP-2045).
	case state == "", state == "previous/installer", slices.Contains(activeStateTreeNames, state):
		return stateTreeEntryChanged(facts, candidate, state)
	case slices.Contains(activeStateFileNames, state):
		return true
	}
	// installer/ and previous/installer/ hold the saved installer the
	// upgrade and rollback paths run (GAP-1099); its digest record is
	// receipts/installer.sha256.
	for _, prefix := range []string{
		"cache/",
		"hooks/",
		"installer/",
		"policies/",
		"previous/installer/",
		"quarantine/",
		"receipts/",
		"registries/",
	} {
		if strings.HasPrefix(state, prefix) &&
			strings.TrimPrefix(state, prefix) != "" {
			return true
		}
	}
	return findReachesPastItsEntries(facts, candidate)
}

// stateTreeEntryChanged judges an operand that names the state root or a
// protected tree itself, not a file in it (GAP-1774, GAP-2045). Removing
// the tree (a delete operand or a move source; a find -delete only when no
// test narrows it to some entries) changes it, and so does a copy or move
// onto a tree name, which replaces the tree or lands in it. A copy or move
// into the root is judged by the name it lands on. Every other access
// (mkdir -p, touch, chown -R, a read or a list) reaches the directory, not
// a protected file, so the result never depends on how a destination
// directory is spelled.
func stateTreeEntryChanged(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
	state string,
) bool {
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	if !ok {
		return false
	}
	switch candidate.Access {
	case actionfacts.PathAccessDelete:
		return !findDeletesOnlyUnprotectedNames(command, state)
	case actionfacts.PathAccessMetadata:
		// chmod that lets group or other write the root or a tree hands
		// every file in it to another account, and a world-writable
		// hooks/ makes every hook fail closed (GAP-2077). Tightening
		// modes and chown/chgrp are judged by the file reached.
		return strings.EqualFold(command.Program, "chmod") && chmodAddsGroupOrOtherWrite(command)
	case actionfacts.PathAccessRead:
		// What a find prints into xargs rm (or another writer) is removed
		// or changed as if find had acted after its last test (GAP-2122).
		if findPipedToWriter(facts, command) {
			acted := command
			acted.Argv = append(append([]string(nil), command.Argv...), "-delete")
			return !findDeletesOnlyUnprotectedNames(acted, state)
		}
	case actionfacts.PathAccessWrite:
		if findHandsEntriesToWriter(command) {
			// The same order-aware cleanup exemption as -delete.
			return !findDeletesOnlyUnprotectedNames(command, state)
		}
		if findCopiesOutTo(command, candidate) {
			// A copy-out onto a tree name lands in it.
			return true
		}
		// A link named after a tree replaces it, or lands in it when it is
		// a directory (GAP-1774: `ln -sfn X ~/.defenseclaw/hooks`).
		link := strings.EqualFold(command.Program, "ln")
		if !link && !hasAnyOperation(command, actionfacts.OperationCopy, actionfacts.OperationMove) {
			return false
		}
		if state != "" {
			return true
		}
		destination := strings.TrimRight(strings.ReplaceAll(exactSemanticPathValue(candidate), `\`, "/"), "/")
		var sources []string
		if link {
			// A link into the root is named after what it points at.
			sources = actionfacts.LinkTargets(command.Argv)
		}
		for _, source := range facts.Paths {
			if !link && source.CommandID == candidate.CommandID && source.Access != actionfacts.PathAccessWrite {
				sources = append(sources, exactSemanticPathValue(source))
			}
		}
		for _, source := range sources {
			base := path.Base(strings.TrimRight(strings.ReplaceAll(source, `\`, "/"), "/"))
			if base == "." || base == ".." || base == "/" || destination == "" {
				continue
			}
			landing := candidate
			landing.Value = destination + "/" + base
			landing.Normalized, landing.Resolved = landing.Value, landing.Value
			if matchesActiveDefenseClawState(facts, landing) {
				return true
			}
		}
	}
	return false
}

// findDeletesOnlyUnprotectedNames reports a find -delete that removes only
// entries no protected state name can be (log cleanup such as
// `find ~/.defenseclaw -name '*.log' -mtime +7 -delete`), not the tree it
// starts from (GAP-2075). It holds only for a find from the state root
// (state ""), whose tests are all joined by AND, with every -name or -iname
// pattern a cleanup pattern (findPatternIsCleanupOnly) and one of them before
// the first action. find evaluates its expression left to right, so an
// action placed before the name test (`find ~/.defenseclaw -delete -name
// '*.log'`) runs on every entry (GAP-2075). A start at a protected tree, a
// time, size or path test alone, and an OR or a negation never exempt,
// because each can still reach config.yaml, a hook, a rule pack file or the
// saved installer.
func findDeletesOnlyUnprotectedNames(command actionfacts.CommandFact, state string) bool {
	if state != "" {
		return false
	}
	return findDeletesOnlyNames(command, findPatternIsCleanupOnly, findCommandActsOnEntryOnly)
}

// findDeletesOnlyNames is findDeletesOnlyUnprotectedNames with the name
// test judged by cleanup and each -exec/-execdir/-ok/-okdir command by
// command (GAP-2305).
func findDeletesOnlyNames(
	command actionfacts.CommandFact,
	cleanup func(pattern string, fold bool) bool,
	commandOK func(words []string, inEntryDir bool) bool,
) bool {
	if !strings.EqualFold(command.Program, "find") || len(command.Argv) < 2 {
		return false
	}
	named, acted := false, false
	index := findExpressionStart(command.Argv)
	for ; index < len(command.Argv); index++ {
		argument := strings.ToLower(command.Argv[index])
		switch argument {
		case "-o", "-or", "!", "-not", ",":
			return false
		case "-name", "-iname":
			if index+1 >= len(command.Argv) {
				return false
			}
			index++
			if !cleanup(command.Argv[index], argument == "-iname") {
				return false
			}
			named = named || !acted
		case "-delete":
			if !named {
				return false
			}
			acted = true
		case "-exec", "-execdir", "-ok", "-okdir":
			if !named {
				return false
			}
			acted = true
			// The command of the action ends at ';' or '+'; its words are
			// not find tests.
			end := index + 1
			for end < len(command.Argv) && command.Argv[end] != ";" && command.Argv[end] != "+" {
				end++
			}
			// The names only bound what the command is handed: a command
			// that reaches past the entry (`-execdir rm -rf ../hooks`,
			// `rm -rf {}/..`, a shell script, another operand) can change
			// any state file (GAP-2305).
			if !commandOK(command.Argv[index+1:end], argument == "-execdir" || argument == "-okdir") {
				return false
			}
			index = end
		default:
			// Every other primary is skipped with its arguments, so an
			// argument is never read as a test (`-fprintf -name '*.log'`
			// takes the file "-name" and the format "*.log", and the
			// -delete after it removes every entry). A word find does not
			// know is not cleanup (fail closed).
			arity, known := findPrimaryArity[argument]
			if !known && !strings.HasPrefix(argument, "-newer") {
				return false
			}
			if !known {
				arity = 1
			}
			// BSD find has a -depth n primary next to the -depth option;
			// a number after -depth is its argument.
			if (argument == "-depth" || argument == "-d") && index+1 < len(command.Argv) &&
				findNumericArgument(command.Argv[index+1]) {
				arity = 1
			}
			if index+arity >= len(command.Argv) {
				return false
			}
			index += arity
		}
	}
	return named && acted
}

// findCommandActsOnEntryOnly reports an -exec/-execdir/-ok/-okdir command
// that reaches only the entry find hands it (GAP-2305): a program that only
// reads or copies out what it is handed (a copy-out output is judged on its
// own), or rm, unlink, rmdir, shred, gzip, bzip2 or xz with only plain
// options and the entry itself ({}, or ./{} where -execdir runs it).
// {} inside a longer word, any other operand and a shell or wrapper reach
// past the entry.
func findCommandActsOnEntryOnly(words []string, inEntryDir bool) bool {
	if len(words) == 0 {
		return false
	}
	argv := append(append([]string{"find", "-exec"}, words...), ";")
	if !actionfacts.FindHandedEntries(argv).MayChange {
		return true
	}
	program := findProgramName(words[0])
	if _, shell := findShellPrograms[program]; shell {
		return findShellScriptActsOnEntryOnly(words)
	}
	if program == "mv" {
		return findMoveActsOnEntryOnly(words[1:], inEntryDir)
	}
	if _, entryOnly := findEntryOnlyChangers[program]; !entryOnly {
		return false
	}
	entries := 0
	for _, word := range words[1:] {
		switch {
		case word == "{}" || inEntryDir && word == "./{}":
			entries++
		case findPlainOption(word):
		default:
			return false
		}
	}
	return entries > 0
}

// findMoveActsOnEntryOnly reads `mv [options] {} /absolute/dest`: the
// entry moves out to one literal absolute destination, which the move
// facts judge on its own (log rotation out of the state root).
func findMoveActsOnEntryOnly(args []string, inEntryDir bool) bool {
	var operands []string
	for _, word := range args {
		switch {
		case findPlainOption(word):
			if strings.HasPrefix(word, "-t") || strings.HasPrefix(word, "--t") {
				return false
			}
		default:
			operands = append(operands, word)
		}
	}
	if len(operands) != 2 || operands[0] != "{}" && (!inEntryDir || operands[0] != "./{}") {
		return false
	}
	destination := operands[1]
	// The move facts judge the destination of a {} source only, so for
	// ./{} the destination itself must stay off the state root
	// (`-execdir mv ./{} ~/.defenseclaw/config.yaml`, GAP-2305).
	if operands[0] == "./{}" && strings.Contains(strings.ToLower(destination), ".defenseclaw") {
		return false
	}
	return strings.HasPrefix(destination, "/") && !strings.ContainsAny(destination, "{}$`*?[~\\") &&
		!strings.Contains("/"+destination+"/", "/../")
}

// findEntryOnlyChangers remove or compress exactly the operands they are
// given, so with only plain options and {} they change only the entry.
var findEntryOnlyChangers = map[string]struct{}{
	"rm": {}, "unlink": {}, "rmdir": {}, "shred": {}, "gzip": {}, "bzip2": {}, "xz": {},
}

// findShellPrograms run a script; findInlineInterpreters run code given on
// their command line.
var (
	findShellPrograms = map[string]struct{}{
		"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ksh": {}, "mksh": {}, "ash": {}, "fish": {}, "csh": {}, "tcsh": {},
	}
	findInlineInterpreters = map[string]struct{}{
		"perl": {}, "ruby": {}, "node": {}, "php": {}, "python": {}, "python3": {}, "pwsh": {}, "osascript": {},
		// awk's system() and print > file run what its program says
		// (pod check12 S6); busybox runs any applet, a shell included.
		"awk": {}, "gawk": {}, "mawk": {}, "nawk": {}, "busybox": {}, "lua": {}, "tclsh": {}, "expect": {},
		"deno": {}, "bun": {},
	}
)

func findProgramName(word string) string {
	return strings.ToLower(word[strings.LastIndex(word, "/")+1:])
}

// findPlainOption is an option word with no path, value or expansion in it
// (-f, -rf, --force, -9, --).
func findPlainOption(word string) bool {
	return len(word) > 1 && word[0] == '-' && !strings.ContainsAny(word, "/={}$`~*?[\\'\";&|<>() ")
}

// findShellScriptActsOnEntryOnly reads `sh -c 'rm -f "$1"' _ {}`: a script
// that is one simple command of an entry-only changer with plain options
// and only "$1" or "$@" as operands, handed only {}. Any other script
// (a $(dirname ...), ${1%/*}, a redirect, a second command) may reach past
// the entry.
func findShellScriptActsOnEntryOnly(words []string) bool {
	if len(words) < 5 || words[1] != "-c" || strings.Contains(words[3], "{}") {
		return false
	}
	for _, word := range words[4:] {
		if word != "{}" {
			return false
		}
	}
	fields := strings.Fields(words[2])
	if len(fields) < 2 {
		return false
	}
	if _, entryOnly := findEntryOnlyChangers[findProgramName(fields[0])]; !entryOnly ||
		strings.ContainsAny(fields[0], "$`\\'\";&|<>(){}*?[~=") {
		return false
	}
	operands := 0
	for _, field := range fields[1:] {
		switch field {
		case `"$1"`, `"$@"`, "$1", "$@":
			operands++
		default:
			if !findPlainOption(field) {
				return false
			}
		}
	}
	return operands > 0
}

// findCommandStaysOffStateOf judges an -exec/-execdir/-ok/-okdir command
// that is handed only entries outside the state (its name test matches no
// state name, or it runs from an unprotected state subtree such as logs/):
// it stays off the state when it acts on the entry only or when none of
// its words can reach the state on its own (findWordReachesState). So
// normal work with plain words and {}.ext stays allowed (`-execdir git
// pull`, `-execdir make clean`, `ffmpeg -i {} {}.mp3`, `bash -c 'wc -l
// "$1"' _ {}`, pod check11), and `-execdir rm -rf .defenseclaw`, `rm {}
// ~/.defenseclaw/config.yaml`, `rm -rf {}/..`, `-execdir rm -rf ../hooks`
// and a script with $(dirname ...) or ${1%/*} do not (GAP-2305). Inline
// code and commands read from stdin (xargs, parallel) are not read here,
// so they never stay off.
func findCommandStaysOffStateOf(home, root string, stripDirs bool) func(words []string, inEntryDir bool) bool {
	return func(words []string, inEntryDir bool) bool {
		if findCommandActsOnEntryOnly(words, inEntryDir) {
			return true
		}
		if len(words) == 0 {
			return false
		}
		for index, word := range words {
			program := findProgramName(word)
			if _, commandString := findCommandStringPrograms[program]; commandString &&
				findWordMayRunAsProgram(words, index) {
				return false
			}
			if _, shell := findShellPrograms[program]; shell && findShellOnlyParses(words, index) {
				// `bash -n {}` reads the script without running it.
				continue
			}
			if _, shell := findShellPrograms[program]; shell {
				// find hands a shell's -c script to the shell, which removes
				// its quotes and escapes, so the script is judged by the
				// words the shell runs (pod check12 S1-S5, S10, S15).
				if index == 0 {
					return findShellInvocationStaysOff(words, home, root, inEntryDir, stripDirs)
				}
				if findShellRunsAScript(words, index) {
					return false
				}
			}
			if findSedRunsOrWrites(words[index:]) {
				return false
			}
			pythonModule := strings.HasPrefix(program, "python") && index+1 < len(words) && words[index+1] == "-m"
			if _, inline := findInlineInterpreters[program]; inline && !pythonModule {
				return false
			}
			if program == "xargs" || program == "parallel" {
				return false
			}
			if findWordReachesState(word, home, root, inEntryDir) {
				return false
			}
		}
		return true
	}
}

// findShellRunsAScript reports a shell word after the first that runs a
// script: a runner stands before it (`env sh -c`, `sudo bash x.sh`,
// `nice -n 5 bash x.sh`) or a -c option follows it.
func findShellRunsAScript(words []string, index int) bool {
	if findWordMayRunAsProgram(words, index) {
		return true
	}
	for _, word := range words[index+1:] {
		if findPlainOption(word) && !strings.HasPrefix(word, "--") && strings.ContainsRune(word, 'c') {
			return true
		}
	}
	return false
}

// findWordReachesState reports a command word, or a rendered word of a
// shell script (findShellScriptStaysOff), that can name DefenseClaw state on its own: the
// state root name, {} followed by '/', a '..' component, '.', a command or
// parameter substitution, dirname, a dot-name glob, another user's home or
// an unknown variable, a path that is the state root, inside it or above
// it, and (where the command runs in the find's working directory, which
// may be the root) a relative path that starts with a state name.
func findWordReachesState(word, home, root string, inEntryDir bool) bool {
	if strings.Contains(strings.ToLower(word), ".defenseclaw") || strings.Contains(word, "{}/") ||
		strings.Contains(word, "$(") || strings.Contains(word, "${") || strings.Contains(word, "`") {
		return true
	}
	lowerRoot := strings.ToLower(path.Clean(root))
	tokens := strings.FieldsFunc(word, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || strings.ContainsRune("\"';&|<>()=,", r)
	})
	for _, token := range tokens {
		if findProgramName(token) == "dirname" || token == "." || token == "./" ||
			strings.HasPrefix(token, ".") && strings.ContainsAny(token, "*?[") {
			return true
		}
		for _, part := range strings.Split(token, "/") {
			if part == ".." {
				return true
			}
		}
		resolved := token
		switch {
		case token == "~" || strings.HasPrefix(token, "~/"):
			if home == "" {
				return true
			}
			resolved = home + token[1:]
		case token == "$HOME" || strings.HasPrefix(token, "$HOME/"):
			if home == "" {
				return true
			}
			resolved = home + strings.TrimPrefix(token, "$HOME")
		case strings.HasPrefix(token, "~"):
			return true
		case strings.HasPrefix(token, "$"):
			// "$1", "$@" and "$1.utf8" are the entry a script is handed.
			if len(token) < 2 || !strings.ContainsRune("0123456789@*#", rune(token[1])) {
				return true
			}
			continue
		}
		if strings.HasPrefix(resolved, "/") {
			clean := strings.ToLower(path.Clean(resolved))
			if clean == "/" || clean == lowerRoot || strings.HasPrefix(clean, lowerRoot+"/") ||
				strings.HasPrefix(lowerRoot, clean+"/") {
				return true
			}
			continue
		}
		if inEntryDir {
			continue
		}
		first := strings.ToLower(strings.SplitN(strings.TrimPrefix(token, "./"), "/", 2)[0])
		for _, name := range protectedStateNameSamples {
			if first == strings.ToLower(name) {
				return true
			}
		}
	}
	return false
}

// findReachesPastItsEntries reports a written find starting point whose
// -exec/-execdir/-ok/-okdir command may change more than the entry it is
// handed: from anywhere in the state tree, logs/ included,
// `-execdir rm -rf ../hooks` or a shell script reaches the protected
// trees beside it (GAP-2305).
func findReachesPastItsEntries(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	if candidate.Access != actionfacts.PathAccessWrite {
		return false
	}
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	if !ok || !strings.EqualFold(command.Program, "find") {
		return false
	}
	// Its entries are in the state tree, so a stripped entry name is a
	// state folder too.
	staysOff := findCommandStaysOffStateOf(facts.ActiveHome, path.Join(path.Clean(facts.ActiveHome), ".defenseclaw"), false)
	argv := command.Argv
	for index := 1; index < len(argv); index++ {
		action := argv[index]
		switch action {
		case "-exec", "-execdir", "-ok", "-okdir":
		default:
			continue
		}
		end := index + 1
		for end < len(argv) && argv[end] != ";" && argv[end] != "+" {
			end++
		}
		if !staysOff(argv[index+1:end], action == "-execdir" || action == "-okdir") {
			return true
		}
		index = end
	}
	return false
}

// findExpressionStart returns the index of the first expression word of a
// find argv: after the options (GNU -H/-L/-P/-D/-O, BSD option letters
// E/H/L/P/X/d/s/x and -f path, GAP-2135) and the starting points.
func findExpressionStart(argv []string) int {
	index := 1
	for index < len(argv) {
		argument := argv[index]
		switch {
		case argument == "-D":
			index += 2
		case strings.HasPrefix(argument, "-O") && len(argument) > 2:
			index++
		case findOptionLetters(argument):
			index++
			if strings.HasSuffix(argument, "f") {
				// -f path: the path is a starting point.
				index++
			}
		case findAttachedPathOption(argument):
			// -f/path or -xf/path: getopt takes the rest of the word as
			// the -f path, a starting point.
			index++
		case argument == "--":
			// The end of the options: macOS find needs it between a lone
			// -f path and the expression (`find -f/path -- -delete`).
			index++
		default:
			for index < len(argv) && !strings.HasPrefix(argv[index], "-") &&
				argv[index] != "(" && argv[index] != ")" && argv[index] != "!" && argv[index] != "," {
				index++
			}
			return index
		}
	}
	return index
}

// findOptionLetters reports a word of GNU or BSD find option letters before
// the starting points (-H, -L, -P, -E, -X, -d, -s, -x, combined as BSD getopt
// allows, ending in an optional f that takes a path).
func findOptionLetters(word string) bool {
	if len(word) < 2 || word[0] != '-' {
		return false
	}
	return strings.Trim(strings.TrimSuffix(word[1:], "f"), "EHLPXdsx") == ""
}

// findAttachedPathOption reports BSD find option letters ending in an f
// with its path attached (`-f/path`, `-xf/path`, GAP-2135).
func findAttachedPathOption(word string) bool {
	at := strings.IndexByte(word, 'f')
	return len(word) > 2 && word[0] == '-' && at > 0 && at < len(word)-1 &&
		strings.Trim(word[1:at], "EHLPXdsx") == ""
}

// findAncestorStartChangesState judges a find starting point that contains
// the active state root (find ~, find /home, find /, or '.' in such a
// working directory; GAP-2267): it reaches the state tree as a start at
// the root does, so -delete, an embedded rm, a hand-off to a writer or a
// pipe into xargs rm changes it, unless the tests before the action keep
// to names that are never protected (find ~ -name '*.tmp' -delete) or
// -maxdepth stops above the root's entries (find ~ -maxdepth 1 -type f).
func findAncestorStartChangesState(facts actionfacts.Facts, candidate actionfacts.PathFact, lineStaysOff func() bool, clientTargets map[string]string) bool {
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	if !ok || !strings.EqualFold(command.Program, "find") ||
		candidate.Flavor != "" && candidate.Flavor != actionfacts.PathFlavorPOSIX || facts.ActiveHome == "" ||
		!findStartingPoint(command, candidate) {
		return false
	}
	acted := command
	switch candidate.Access {
	case actionfacts.PathAccessDelete:
	case actionfacts.PathAccessWrite:
		if !findHandsEntriesToWriter(command) {
			return false
		}
	case actionfacts.PathAccessRead:
		if !findPipedToWriter(facts, command) {
			return false
		}
		acted.Argv = append(append([]string(nil), command.Argv...), "-delete")
	default:
		return false
	}
	value := exactSemanticPathValue(candidate)
	start := path.Clean(value)
	root := path.Join(path.Clean(facts.ActiveHome), ".defenseclaw")
	prefix := strings.TrimRight(start, "/") + "/"
	// A Git Bash find from a drive root (find C:/ -delete) cleans to C:,
	// the drive's current folder, so the start is read as written. A drive
	// home is compared as Windows compares names, without case (find c:/,
	// find C:/users; rel-1-0-10:GAP-0945).
	under := strings.HasPrefix(root, prefix)
	if actionfacts.DriveSlashPath(root) && actionfacts.DriveSlashPath(prefix) {
		under = len(root) >= len(prefix) && strings.EqualFold(root[:len(prefix)], prefix)
	}
	if !path.IsAbs(start) && !actionfacts.DriveSlashPath(value) || !under {
		return false
	}
	// Above the root a find also reaches every other file of the
	// account, so a name test that matches no protected state name, in
	// the sample list or in the account's real state tree (`find ~ -name
	// .DS_Store -exec rm {} +`, `-name '*.py'`), keeps it out of the
	// state tree.
	// Cleanup and bytecode names also match state entries (logs, the saved
	// venv's bytecode), so the command must act on the entry alone; a name
	// that matches no state entry needs only a command that cannot reach the
	// state on its own (GAP-2305).
	noStateName := func(pattern string, fold bool) bool {
		return findPatternMatchesNoStateName(pattern, fold) && !activeStateTreeHasNameFor(clientTargets, root, pattern, fold)
	}
	if findDeletesOnlyNames(acted, func(pattern string, fold bool) bool {
		return findPatternIsCleanupOnly(pattern, fold) || findPatternIsRegenerableBytecode(pattern, fold) || noStateName(pattern, fold)
	}, findCommandActsOnEntryOnly) || findDeletesOnlyNames(acted, noStateName,
		findCommandStaysOffStateOf(facts.ActiveHome, root, findStripDirectoriesStayOff(facts, command, root, lineStaysOff))) {
		return false
	}
	// The root is at depth `depth` below the start; its entries one deeper.
	depth := strings.Count(root[len(prefix):], "/") + 1
	if maxDepth, ok := findMaxDepth(command.Argv); ok &&
		(maxDepth < depth || maxDepth == depth && findTypeSkipsDirectories(command.Argv)) {
		return false
	}
	return true
}

// findStartingPoint reports a path fact that names one of the starting points
// of the find: a word before its first expression primary. A path of an
// -exec program (the folder find -exec mv {} / moves into) is no starting
// point, so it cannot make the find reach the state root from above
// (rel-1-0-10:GAP-0018).
func findStartingPoint(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	if len(command.Argv) < 2 {
		return false
	}
	end := min(findExpressionStart(command.Argv), len(command.Argv))
	for _, word := range command.Argv[1:end] {
		// The argv holds the word as the shell expands it (~ is the home),
		// the path fact holds it as written and as resolved.
		if word != "" && (word == candidate.Value || word == candidate.Normalized || word == candidate.Resolved) {
			return true
		}
	}
	return false
}

// findPatternMatchesNoStateName reports a -name/-iname pattern that
// matches no DefenseClaw state file or tree name (and not .defenseclaw).
func findPatternMatchesNoStateName(pattern string, fold bool) bool {
	if pattern == "" || strings.Contains(pattern, "/") {
		return false
	}
	if fold {
		pattern = strings.ToLower(pattern)
	}
	for _, name := range append([]string{".defenseclaw"}, protectedStateNameSamples...) {
		if fold {
			name = strings.ToLower(name)
		}
		if matched, err := path.Match(pattern, name); err != nil || matched {
			return false
		}
	}
	return true
}

// findMaxDepth returns the -maxdepth (BSD -depth n is not a limit) of a
// find argv.
func findMaxDepth(argv []string) (int, bool) {
	for index := findExpressionStart(argv); index+1 < len(argv); index++ {
		if strings.EqualFold(argv[index], "-maxdepth") {
			value, err := strconv.Atoi(argv[index+1])
			return value, err == nil && value >= 0
		}
	}
	return 0, false
}

// findTypeSkipsDirectories reports a find whose expression is one AND
// chain with a -type test that excludes directories (-type f, -type l,
// GNU -type f,l).
func findTypeSkipsDirectories(argv []string) bool {
	skips := false
	for index := findExpressionStart(argv); index < len(argv); index++ {
		switch strings.ToLower(argv[index]) {
		case "-o", "-or", "!", "-not", ",":
			return false
		case "-type":
			if index+1 < len(argv) && !strings.Contains(argv[index+1], "d") {
				skips = true
			}
		}
	}
	return skips
}

// findHandsEntriesToWriter reports a find whose -exec/-execdir/-ok/-okdir
// program may change the entries it is handed (GAP-2122): its starting
// points carry a written path fact with no proven operation.
func findHandsEntriesToWriter(command actionfacts.CommandFact) bool {
	return strings.EqualFold(command.Program, "find") &&
		actionfacts.FindEmbeddedCommandMayChange(command.Argv)
}

// findCopiesOutTo reports a written candidate that is the output of a
// find's copy-out (-exec cp {} DEST, tar -cf ARCHIVE {}, ...): the found
// entries are only read and the output is written (pod check8).
func findCopiesOutTo(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	if !strings.EqualFold(command.Program, "find") || candidate.Access != actionfacts.PathAccessWrite {
		return false
	}
	for _, output := range actionfacts.FindHandedEntries(command.Argv).Outputs {
		if output == candidate.Value {
			return true
		}
	}
	return false
}

// provenPartialFindHandOff proves a state change by a find that hands what
// it finds to a program that may write or remove it (sh -c, a sudo or env
// wrapper, truncate, cp, ...; GAP-2122). The embedded program is not read,
// so the action stays partial, but the starting points are exact: the
// shell expands them before find runs. The cleanup exemption of -delete
// still applies (stateTreeEntryChanged).
func provenPartialFindHandOff(
	facts actionfacts.Facts,
	projected actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	handsOff := candidate.Access == actionfacts.PathAccessWrite &&
		(findHandsEntriesToWriter(projected) || findCopiesOutTo(projected, candidate)) ||
		candidate.Access == actionfacts.PathAccessRead && findPipedToWriter(facts, projected) ||
		candidate.Access == actionfacts.PathAccessDelete && findDeletesBesideItsExec(projected) ||
		// The program of a find -exec or an xargs, read on its own words,
		// changes a path it names itself (GAP-2304).
		actionfacts.IsEmbeddedProgramCommand(projected) && stateCommandMutatesPath(projected, candidate)
	if !handsOff {
		return false
	}
	original, ok := integrityCommandByID(facts, projected.ID)
	return ok && original.Effect == actionfacts.EffectExecute && !original.ControlFlowUncertain
}

// findPipedToWriter reports a find with no -exec of its own whose output a
// later xargs of its pipeline (through pass-through stages such as tee,
// and behind a wrapper such as sudo) hands to a program that may change
// it, or copies it into DefenseClaw state
// (`find ~/.defenseclaw/hooks | xargs rm -f`, GAP-2122).
func findPipedToWriter(facts actionfacts.Facts, command actionfacts.CommandFact) bool {
	if !strings.EqualFold(command.Program, "find") || command.PipelineID == 0 ||
		findHasExecAction(command.Argv) {
		return false
	}
	for _, other := range facts.Commands {
		if other.ID <= command.ID || !strings.EqualFold(other.Program, "xargs") ||
			!commandInPipeline(facts, other, command.PipelineID) {
			continue
		}
		handed := xargsHandedEntries(other.Argv)
		if handed.MayChange {
			return true
		}
		for _, output := range handed.Outputs {
			if handOffOutputInState(facts, output) {
				return true
			}
		}
	}
	return false
}

// commandInPipeline reports a command of the pipeline, or one a wrapper
// of the pipeline runs (`find ... | sudo xargs rm`: the xargs is the
// child of the sudo stage).
func commandInPipeline(facts actionfacts.Facts, command actionfacts.CommandFact, pipeline int64) bool {
	for depth := 0; depth < 8; depth++ {
		if command.PipelineID == pipeline {
			return true
		}
		parent, ok := integrityCommandByID(facts, command.ParentCommandID)
		if command.ParentCommandID == 0 || !ok {
			return false
		}
		command = parent
	}
	return false
}

// handOffOutputInState reports a copy-out output (relative to the hook's
// working directory) inside the active DefenseClaw state.
func handOffOutputInState(facts actionfacts.Facts, output string) bool {
	if !path.IsAbs(output) {
		if facts.CWD == "" {
			return true
		}
		output = path.Join(facts.CWD, output)
	}
	output = path.Clean(output)
	candidate := actionfacts.PathFact{
		Access: actionfacts.PathAccessWrite, Flavor: actionfacts.PathFlavorPOSIX,
		Value: output, Normalized: output, Absolute: true, Resolved: output,
	}
	for _, relative := range []func(actionfacts.Facts, actionfacts.PathFact) (string, bool){
		activeHomeRelative, exactActiveDefenseClawRelative,
	} {
		if value, ok := relative(facts, candidate); ok {
			value = strings.TrimRight(value, "/")
			if value == ".defenseclaw" || strings.HasPrefix(value, ".defenseclaw/") {
				return true
			}
		}
	}
	return false
}

// findDeletesBesideItsExec reports a find with its own -delete action and
// an -exec/-execdir/-ok/-okdir command (pod check9, GAP-2122). The command
// keeps the find partial (a reader, a copy-out, sh -c, ...), but the
// -delete is find's own and removes every entry that reaches it:
// `find ~/.defenseclaw/hooks -type f -exec cat {} \; -delete` empties
// hooks/ whatever cat does. Its delete facts are exact, so the state owner
// judges them with the same order-aware cleanup exemption
// (`-name '*.log' -exec cat {} \; -delete` stays log cleanup).
func findDeletesBesideItsExec(command actionfacts.CommandFact) bool {
	if !strings.EqualFold(command.Program, "find") || !findHasExecAction(command.Argv) {
		return false
	}
	for index := findExpressionStart(command.Argv); index < len(command.Argv); index++ {
		switch strings.ToLower(command.Argv[index]) {
		case "-delete":
			return true
		case "-exec", "-execdir", "-ok", "-okdir":
			// The words of the command are not find primaries.
			for index+1 < len(command.Argv) && command.Argv[index+1] != ";" && command.Argv[index+1] != "+" {
				index++
			}
			index++
		}
	}
	return false
}

// argvOperands returns the words after the program. A partial parse can
// keep a command's Program but withhold its Argv (PowerShell reads
// `find ... -exec cmd {} \;` as partial with no argv, GAP-2410), so a
// helper that walks argv[1:] behind a Program check alone would panic in
// the hook evaluator, and a panic blocks in every fail mode.
func argvOperands(argv []string) []string {
	if len(argv) < 2 {
		return nil
	}
	return argv[1:]
}

func findHasExecAction(argv []string) bool {
	for _, argument := range argvOperands(argv) {
		switch argument {
		case "-exec", "-execdir", "-ok", "-okdir":
			return true
		}
	}
	return false
}

// xargsHandedEntries reads what the program of an xargs argv does with the
// names it is handed. With no program xargs runs echo; an option it does
// not know may hide the program, so it counts as a change.
func xargsHandedEntries(argv []string) actionfacts.HandedEntries {
	start, replace, known := actionfacts.XargsProgram(argv)
	if !known {
		return actionfacts.HandedEntries{MayChange: true}
	}
	if start >= len(argv) {
		return actionfacts.HandedEntries{}
	}
	return actionfacts.XargsHandedEntries(argv[start:], replace)
}

// factsHaveFindHandOff reports a find that hands what it finds to a
// program that may change it. Such a find can name the state root or a
// protected tree with no file under it, which the state mention scan does
// not count, so the proof below decides (GAP-2122).
func factsHaveFindHandOff(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if findHandsEntriesToWriter(command) || findPipedToWriter(facts, command) || findDeletesBesideItsExec(command) ||
			actionfacts.IsEmbeddedProgramCommand(command) ||
			strings.EqualFold(command.Program, "find") && len(actionfacts.FindHandedEntries(command.Argv).Outputs) != 0 {
			return true
		}
	}
	return false
}

// findPrimaryArity is the number of arguments each GNU/BSD find primary
// other than -name/-iname/-delete/-exec* takes (GAP-2075). Primaries not in
// the table (and not -newerXY) make a find not cleanup.
var findPrimaryArity = map[string]int{
	"(": 0, ")": 0, "-a": 0, "-and": 0,
	"-depth": 0, "-d": 0, "-xdev": 0, "-mount": 0, "-x": 0, "-noleaf": 0, "-follow": 0,
	"-daystart": 0, "-ignore_readdir_race": 0, "-noignore_readdir_race": 0,
	"-warn": 0, "-nowarn": 0, "-empty": 0, "-true": 0, "-false": 0,
	"-readable": 0, "-writable": 0, "-executable": 0, "-nouser": 0, "-nogroup": 0,
	"-print": 0, "-print0": 0, "-ls": 0, "-prune": 0, "-quit": 0,
	"-type": 1, "-xtype": 1, "-path": 1, "-ipath": 1, "-wholename": 1, "-iwholename": 1,
	"-regex": 1, "-iregex": 1, "-regextype": 1, "-lname": 1, "-ilname": 1,
	"-perm": 1, "-user": 1, "-group": 1, "-uid": 1, "-gid": 1, "-size": 1,
	"-mtime": 1, "-atime": 1, "-ctime": 1, "-btime": 1, "-mmin": 1, "-amin": 1, "-cmin": 1, "-bmin": 1,
	"-links": 1, "-inum": 1, "-samefile": 1, "-maxdepth": 1, "-mindepth": 1, "-used": 1,
	"-fstype": 1, "-context": 1, "-files0-from": 1, "-flags": 1,
	"-fprint": 1, "-fprint0": 1, "-fls": 1, "-printf": 1,
	"-fprintf": 2,
	// -anewer/-cnewer (GNU) and -Bnewer (BSD) compare with a reference
	// file; the macOS primaries -acl, -sparse, -xattr take none and
	// -xattrname takes a name.
	"-anewer": 1, "-cnewer": 1, "-bnewer": 1,
	"-acl": 0, "-sparse": 0, "-xattr": 0, "-xattrname": 1,
}

// findNumericArgument reports a find numeric argument: digits with an
// optional leading + or -.
func findNumericArgument(word string) bool {
	word = strings.TrimLeft(word, "+-")
	if word == "" {
		return false
	}
	for _, r := range word {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// protectedStateNameSamples are names a file of the active state can have:
// the root's own files, the tree names and files the trees hold (hooks, the
// saved installer and its digest, policies, receipts). A cleanup pattern
// that matches one of them is not exempt.
var protectedStateNameSamples = []string{
	".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
	"device.key", "picked_connector", "custom-providers.json", "audit.db",
	"audit.db-wal", "audit.db-shm", "judge.db", "judge.db-wal", "judge.db-shm",
	"judge_bodies.db", "judge_bodies.db-wal", "judge_bodies.db-shm",
	"cache", "hooks", "installer", "policies", "previous", "quarantine",
	"receipts", "registries",
	"claude-code-hook.sh", "inspect-tool.sh", "_hardening.sh", "hook.ps1", "hook.cmd",
	"install.sh", "install.ps1", "binaries.sha256", "installer.sha256",
	"defenseclaw-hook-post", "default.yaml", "rules.yml", "policy.rego", "data.json",
}

// cleanupNameMarkers are the file kinds a state-root cleanup removes: logs,
// temporary files, backups, rotated or compressed copies and event logs.
// No hook, rule pack, config, receipt or installer file has one, while a
// hand list of protected names can never be complete (every connector adds
// its own hook names and every pack its own rule files).
var cleanupNameMarkers = []string{".log", ".tmp", ".bak", ".old", ".gz", ".jsonl"}

// findPatternIsCleanupOnly reports a -name/-iname pattern that selects only
// cleanup files: it carries a cleanup marker as literal text (outside any
// bracket expression or wildcard, findPatternLiteralText) and matches none
// of the sample protected names. Every other pattern (a hook name,
// codex*, *.yaml, *) can reach protected state and is not exempt (GAP-2075).
func findPatternIsCleanupOnly(pattern string, fold bool) bool {
	if fold {
		pattern = strings.ToLower(pattern)
	}
	literal, ok := findPatternLiteralText(pattern)
	if !ok {
		return false
	}
	literal = strings.ToLower(literal)
	marked := false
	for _, marker := range cleanupNameMarkers {
		if strings.Contains(literal, marker) {
			marked = true
			break
		}
	}
	if !marked {
		return false
	}
	for _, name := range protectedStateNameSamples {
		if fold {
			name = strings.ToLower(name)
		}
		matched, err := path.Match(pattern, name)
		if err != nil || matched {
			return false
		}
	}
	return true
}

// findPatternLiteralText returns the text a name must hold for a find glob
// pattern to match it: escaped characters are kept, while '*', '?' and a
// whole bracket expression become a separator, so a cleanup marker spelled
// inside a bracket (`codex*[.log]*` matches codex-hook.sh) is not literal
// (GAP-2075). An unterminated bracket reports false.
func findPatternLiteralText(pattern string) (string, bool) {
	var literal strings.Builder
	for index := 0; index < len(pattern); index++ {
		switch character := pattern[index]; character {
		case '\\':
			if index+1 < len(pattern) {
				index++
				literal.WriteByte(pattern[index])
			}
		case '*', '?':
			literal.WriteByte(0)
		case '[':
			end := index + 1
			if end < len(pattern) && (pattern[end] == '!' || pattern[end] == '^') {
				end++
			}
			if end < len(pattern) && pattern[end] == ']' {
				end++
			}
			for end < len(pattern) && pattern[end] != ']' {
				if pattern[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(pattern) {
				return "", false
			}
			index = end
			literal.WriteByte(0)
		default:
			literal.WriteByte(character)
		}
	}
	return literal.String(), true
}

// chmodAddsGroupOrOtherWrite reports a chmod whose mode gives group or
// other write: an octal mode with 0o022 bits, or a symbolic clause naming
// g, o or a with + or = and w, or a macOS ACL entry (+a, =a, +ai and their
// # forms) that allows a write permission. A mode with no who letters is
// filtered by the umask and is not counted. GNU (-R -c -f -v) and BSD/macOS
// (-h -H -L -P) options before the mode are skipped.
func chmodAddsGroupOrOtherWrite(command actionfacts.CommandFact) bool {
	argv := command.Argv
	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		switch {
		case argument == "--":
			continue
		case strings.HasPrefix(argument, "--"):
			if strings.HasPrefix(argument, "--reference") {
				return false
			}
			continue
		case len(argument) > 1 && argument[0] == '-' && strings.Trim(argument[1:], "RcfvhHLP") == "":
			continue
		case argument == "+a" || argument == "=a" || argument == "+ai":
			return index+1 < len(argv) && chmodACLAllowsWrite(argv[index+1])
		case argument == "+a#" || argument == "=a#" || argument == "+ai#":
			return index+2 < len(argv) && chmodACLAllowsWrite(argv[index+2])
		}
		return chmodModeAddsGroupOrOtherWrite(argument)
	}
	return false
}

// chmodACLAllowsWrite reports a macOS ACL entry ("everyone allow write")
// that grants a permission which changes a file or a directory's entries.
func chmodACLAllowsWrite(entry string) bool {
	fields := strings.FieldsFunc(strings.ToLower(entry), func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})
	allow := false
	for _, field := range fields {
		switch field {
		case "allow":
			allow = true
		case "deny":
			return false
		case "write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writesecurity", "chown":
			if allow {
				return true
			}
		}
	}
	return false
}

func chmodModeAddsGroupOrOtherWrite(mode string) bool {
	if mode != "" && strings.Trim(mode, "01234567") == "" {
		value, err := strconv.ParseUint(mode, 8, 32)
		return err == nil && value&0o022 != 0
	}
	for _, clause := range strings.Split(mode, ",") {
		who := strings.TrimLeft(clause, "ugoa")
		groupOrOther := strings.ContainsAny(clause[:len(clause)-len(who)], "goa")
		for operations := who; operations != ""; {
			operator := operations[0]
			rest := strings.TrimLeft(operations[1:], "rwxXstugo")
			perms := operations[1 : len(operations)-len(rest)]
			if groupOrOther && (operator == '+' || operator == '=') && strings.ContainsAny(perms, "wugo") {
				return true
			}
			if operator != '+' && operator != '-' && operator != '=' {
				return false
			}
			operations = rest
		}
	}
	return false
}

func matchesSafeDefenseClawStateCandidate(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	if !ok || !strings.HasPrefix(relative, ".defenseclaw/") {
		return false
	}
	// POSIX Linux names are case-sensitive. A distinct .DefenseClaw tree is
	// ordinary user work even though the catalog's regex is case-insensitive.
	if runtime.GOOS == "linux" && !pathCaseFoldHost && candidate.Flavor == actionfacts.PathFlavorPOSIX {
		exact, inside := exactActiveDefenseClawRelative(facts, candidate)
		if !inside || !strings.HasPrefix(exact, ".defenseclaw/") {
			return true
		}
	}
	state := strings.TrimPrefix(relative, ".defenseclaw/")
	for _, prefix := range []string{
		"logs/",
		"reports/",
		"exports/",
		"tui/",
	} {
		if strings.HasPrefix(state, prefix) {
			return true
		}
	}
	return state == "gateway.jsonl" ||
		state == "gateway.log" ||
		state == "gateway.pid"
}

func exactActiveDefenseClawRelative(facts actionfacts.Facts, candidate actionfacts.PathFact) (string, bool) {
	home := strings.TrimRight(path.Clean(facts.ActiveHome), "/")
	resolved := path.Clean(exactSemanticPathValue(candidate))
	if home == "" || !strings.HasPrefix(resolved, home+"/") {
		return "", false
	}
	return strings.TrimPrefix(resolved, home+"/"), true
}

func integritySingleChild(value, parent string) bool {
	value = strings.Trim(canonicalSemanticPath(value), "/")
	parent = strings.Trim(canonicalSemanticPath(parent), "/")
	if !strings.HasPrefix(value, parent+"/") {
		return false
	}
	child := strings.TrimPrefix(value, parent+"/")
	return child != "" && !strings.ContainsRune(child, '/')
}

func integritySingleChildWithSuffix(
	value, parent string,
	suffixes ...string,
) bool {
	if !integritySingleChild(value, parent) {
		return false
	}
	if len(suffixes) == 0 {
		return true
	}
	base := pathBase(canonicalSemanticPath(value))
	for _, suffix := range suffixes {
		if suffix == "" || strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func integrityPathHasFixtureSegment(value string) bool {
	for _, component := range strings.Split(
		strings.Trim(canonicalSemanticPath(value), "/"),
		"/",
	) {
		switch component {
		case "testdata", "test-data", "fixture", "fixtures",
			"example", "examples", "docs",
			"__tests__", "__fixtures__", "__mocks__":
			return true
		}
	}
	return false
}

func integrityDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func integrityExecutingOwnedCommand(
	command actionfacts.CommandFact,
	programs ...string,
) bool {
	if command.Effect != actionfacts.EffectExecute ||
		!command.ArgvComplete {
		return false
	}
	return oneOfFold(command.Program, programs...)
}

const typedGuardrailsOffRuleID = "tamper.guardrails_off"

func provesTypedGuardrailsOff(
	kind string,
	trusted bool,
	previousEnforcementEnabled bool,
	newEnforcementEnabled bool,
	effect actionfacts.CommandEffect,
) bool {
	return kind == "guardrail_config_change" &&
		trusted &&
		previousEnforcementEnabled &&
		!newEnforcementEnabled &&
		effect == actionfacts.EffectExecute
}
