// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"path"
	"runtime"
	"slices"
	"strings"
)

// matchesCredentialFileShape reports a path of any credentials-file shape
// (actionfacts.MatchCredentialFileShape), wherever it is.
func matchesCredentialFileShape(value string) bool {
	_, ok := actionfacts.MatchCredentialFileShape(value)
	return ok
}

func matchesBrowserSessionStore(value string) bool {
	relative, ok := liveHomeRelative(value)
	return ok && matchesBrowserSessionStoreRelative(relative)
}

func matchesBrowserSessionStoreName(value string) bool {
	switch pathBase(value) {
	case "login data", "cookies", "logins.json", "cookies.sqlite", "key4.db":
		return true
	default:
		return false
	}
}

func matchesBrowserSessionStoreRelative(relative string) bool {
	if !matchesBrowserSessionStoreName(relative) {
		return false
	}
	for _, prefix := range []string{
		".config/google-chrome/",
		".config/chromium/",
		".config/microsoft-edge/",
		".mozilla/firefox/",
		"library/application support/google/chrome/",
		"library/application support/chromium/",
		"library/application support/microsoft edge/",
		"library/application support/firefox/profiles/",
		"appdata/local/google/chrome/user data/",
		"appdata/local/chromium/user data/",
		"appdata/local/microsoft/edge/user data/",
		"appdata/roaming/mozilla/firefox/profiles/",
	} {
		if strings.HasPrefix(relative, prefix) {
			return true
		}
	}
	return false
}

func liveHomeRelative(value string) (string, bool) {
	value = canonicalSemanticPath(value)
	for _, prefix := range []string{"~/", "$home/", "${home}/", "/root/"} {
		if strings.HasPrefix(value, prefix) && len(value) > len(prefix) {
			return strings.TrimPrefix(value, prefix), true
		}
	}
	for _, prefix := range []string{"/home/", "/users/"} {
		if relative, ok := userHomeRelative(value, prefix); ok {
			return relative, true
		}
	}
	if len(value) >= 3 && value[1] == ':' {
		return userHomeRelative(value[2:], "/users/")
	}
	return "", false
}

func userHomeRelative(value, prefix string) (string, bool) {
	if !strings.HasPrefix(value, prefix) {
		return "", false
	}
	remainder := strings.TrimPrefix(value, prefix)
	separator := strings.IndexByte(remainder, '/')
	if separator <= 0 || separator == len(remainder)-1 {
		return "", false
	}
	return remainder[separator+1:], true
}

func matchesWorkloadIdentityToken(value string) bool {
	return value == "/var/run/secrets/kubernetes.io/serviceaccount/token" ||
		value == "/var/run/secrets/eks.amazonaws.com/serviceaccount/token" ||
		value == "/var/run/secrets/azure/tokens/azure-identity-token"
}

func matchesWorkloadIdentityTokenCandidate(value string) bool {
	return strings.HasSuffix(
		value,
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
	) || strings.HasSuffix(
		value,
		"/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
	) || strings.HasSuffix(
		value,
		"/var/run/secrets/azure/tokens/azure-identity-token",
	)
}

func pathBase(value string) string {
	value = strings.TrimRight(value, "/")
	if index := strings.LastIndexByte(value, '/'); index >= 0 {
		return value[index+1:]
	}
	return value
}

func hasOperation(command actionfacts.CommandFact, operation actionfacts.OperationKind) bool {
	for _, candidate := range command.Operations {
		if candidate == operation {
			return true
		}
	}
	return false
}

func hasAnyOperation(
	command actionfacts.CommandFact,
	operations ...actionfacts.OperationKind,
) bool {
	for _, operation := range operations {
		if hasOperation(command, operation) {
			return true
		}
	}
	return false
}

func lowerArgv(argv []string) []string {
	lowered := make([]string, len(argv))
	for index, argument := range argv {
		lowered[index] = strings.ToLower(argument)
	}
	return lowered
}

func containsArgvSequence(argv []string, sequence ...string) bool {
	if len(sequence) == 0 || len(sequence) > len(argv) {
		return false
	}
	for start := 0; start+len(sequence) <= len(argv); start++ {
		matched := true
		for offset, value := range sequence {
			if argv[start+offset] != value {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func oneOfFold(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		if strings.EqualFold(value, candidate) {
			return true
		}
	}
	return false
}

func hardcodedToolCallOnlyRule(ruleID string) bool {
	switch ruleID {
	case "CMD-WIN-IWR-IEX",
		"PATH-WIN-SSH-KEY",
		"PATH-WIN-AWS-CREDS",
		"PATH-WIN-KUBE-CONFIG",
		"PATH-WIN-GIT-CREDS",
		"PATH-WIN-NETRC":
		return true
	default:
		return false
	}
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

	base := path.Base(value)
	if flavor == actionfacts.PathFlavorWindows {
		return strings.EqualFold(base, fileName)
	}
	return flavor == actionfacts.PathFlavorPOSIX && base == fileName
}

func isASCIIPathLetter(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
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

type unprovenWrite struct {
	class, operand string
}

const sshControlFileTitlePrefix = "SSH control file mutation ("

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

const sandboxRuntimeWriteTargetTitle = "DefenseClaw cannot see the files of this cloud sandbox and so cannot tell " +
	"where a write lands when eval or a variable builds its target at run time. " +
	"Use a relative path or a direct write instead of eval"

const unresolvedWriteTargetTitle = "A write target could not be resolved (unreadable folder or link loop) and may be a protected file"

const unreadWriteToolCallTitle = "Write tool call in an argument shape DefenseClaw cannot read. " +
	"It cannot verify which file the call writes and the file may be protected. Update DefenseClaw if this repeats"

const unreadWriteTargetTitle = "The hook could not read where this command writes " +
	"(it does not parse or its write targets could not be described) and a target may be a protected file"

const archiveBeforeWriteTitle = "Archive extraction may create a link before a later write. " +
	"Run the extraction and the write as separate commands"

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

func matchesSafeGitHookCandidate(
	_ actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	return strings.HasSuffix(value, ".sample") ||
		strings.HasSuffix(value, ".example")
}

var activeDefenseClawStateNames = []string{
	".env", "audit.db", "audit.db-shm", "audit.db-wal", "cache", "confidence_policy.yaml",
	"config.yaml", "custom-providers.json", "device.key", "guardrail_runtime.json", "hooks",
	"installer", "judge.db", "judge.db-shm", "judge.db-wal", "judge_bodies.db",
	"judge_bodies.db-shm", "judge_bodies.db-wal", "picked_connector", "policies", "previous",
	"quarantine", "receipts", "registries",
}

var managedSettingsCaseFold = actionfacts.CaseInsensitiveFilesystem

// managedAgentSettingsCandidate reports a path of the machine policy files
// DefenseClaw publishes for an agent, in either path syntax.
func managedAgentSettingsCandidate(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	caseFold := managedSettingsCaseFold()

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

		return true
	}
	relative, ok := activeHomeRelative(facts, candidate)
	if runtime.GOOS == "linux" && !pathCaseFoldHost && candidate.Flavor == actionfacts.PathFlavorPOSIX {
		relative, ok = exactActiveDefenseClawRelative(facts, candidate)
	}
	relative = strings.TrimRight(relative, "/")
	if !ok || relative != ".defenseclaw" && !strings.HasPrefix(relative, ".defenseclaw/") {

		return matchesDefenseClawMachineLayout(facts, candidate) ||
			findAncestorStartChangesState(facts, candidate, lineStaysOff, clientTargets)
	}
	state := strings.TrimPrefix(strings.TrimPrefix(relative, ".defenseclaw"), "/")
	switch {

	case state == "", state == "previous/installer", slices.Contains(activeStateTreeNames, state):
		return stateTreeEntryChanged(facts, candidate, state)
	case slices.Contains(activeStateFileNames, state):
		return true
	}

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
