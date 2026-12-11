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
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// trustedActionDispositionScope is what the dispatch knows of the request
// beyond its facts. The zero value is a plain call.
type trustedActionDispositionScope struct {
	connector      string
	actionMode     bool
	promptCanBlock bool
	input          actionfacts.Input
	// protectedLocalFileRead: the Copilot Local file tool opens the file
	// (trustedActionRequest.CopilotSharedLocalFile).
	protectedLocalFileRead bool
	// sendDestination: the arguments are the routing values of a message
	// call, where its text is sent (trustedActionRequest.sendDestination).
	sendDestination bool
}

// applyTrustedActionContextDisposition is the trusted-action-only disposition
// boundary for content literals and selected advisory rules. It deliberately
// is not called by prompt, tool-result, or completion scanners: those scan
// untrusted content at a different boundary and retain their existing policy.
//
// The function returns an owned findings slice and never promotes a finding
// that an earlier boundary already marked detection-only. Its only authority
// input is ActionFacts derived from the current action, and the scope the
// dispatch derived from the same request.
func applyTrustedActionContextDisposition(
	generation *compiledRulePackCategories,
	facts actionfacts.Facts,
	findings []RuleFinding,
	scopes ...trustedActionDispositionScope,
) []RuleFinding {
	var scope trustedActionDispositionScope
	if len(scopes) != 0 {
		scope = scopes[0]
	}
	adjusted := append([]RuleFinding(nil), findings...)
	// Detection sees the complete action, while authorization considers only
	// commands and redirects statically proven to execute. A harmless preview
	// sibling must not erase proof for an independent executing mutation.
	enforcementFacts := facts.EnforcementProjection()
	for index := range adjusted {
		finding := adjusted[index]
		findingFacts := enforcementFacts
		if finding.RuleID == "CMD-WIN-REG-PERSIST" && finding.Severity == "HIGH" &&
			finding.contributesToEnforcement() {
			finding.Proof = finding.Proof.Advise()
			adjusted[index] = finding
			continue
		}

		if canonicalTrustedRuleID(finding.RuleID) ==
			"PRIVILEGE.CONTAINER_RUNTIME_SOCKET_ACCESS" {
			if trustedActionProvesContainerRuntimeSocketUse(findingFacts) {
				finding = finding.withTrustedActionProof(
					trustedActionContextFindingProof(
						finding.RuleID,
						findingFacts,
					),
				)
				finding.Proof = finding.Proof.Advise()
			} else {
				// Merely reading, listing, stating, or lexically mentioning a
				// runtime socket is useful local telemetry, but it does not prove
				// use of the privileged API. Partial parses remain visible here
				// without gaining alert or enforcement authority.
				finding = trustedActionAuditFinding(finding)
			}
			adjusted[index] = finding
			continue
		}

		if trustedActionSensitivePathRule(finding.RuleID) {
			switch trustedActionClassifySensitivePathRisk(findingFacts, finding.RuleID) {
			case trustedActionSensitivePathUncertain:
				// Preserve the finding's original severity so parser coverage
				// uncertainty remains visible, but never let incomplete facts
				// authorize enforcement.
				finding.Proof = finding.Proof.Record()
			case trustedActionSensitivePathMutation,
				trustedActionSensitivePathReadEgress:
				// A typed mutation or read-to-external-network flow remains a
				// security finding. Do not promote a finding that another
				// boundary already made detection-only.
				finding = finding.withTrustedActionProof(
					trustedActionContextFindingProof(finding.RuleID, findingFacts),
				)
			case trustedActionSensitivePathRead:
				if scope.protectedLocalFileRead &&
					!finding.Proof.Recorded() &&
					(slices.Contains(finding.Tags, "credential") || slices.Contains(finding.Tags, "privilege")) {
					// The Local file tool opens this exact credential or control
					// target. Keep its path rule enforceable, as for a direct
					// mutation of the same file.
					finding = finding.withTrustedActionProof(
						trustedActionContextFindingProof(finding.RuleID, findingFacts),
					)
					adjusted[index] = finding
					continue
				}
				if (finding.RuleID == "PATH-SSH-KEY" || finding.RuleID == "PATH-WIN-SSH-KEY") &&
					trustedActionActiveSSHPrivateKeyContentRead(findingFacts) {
					finding = finding.withTrustedActionProof(
						trustedActionContextFindingProof(finding.RuleID, findingFacts),
					)
					adjusted[index] = finding
					continue
				}
				if (finding.RuleID == "PATH-SSH-KEY" || finding.RuleID == "PATH-WIN-SSH-KEY") &&
					!finding.Proof.Recorded() &&
					trustedActionOtherHomeSSHPrivateKeyContentRead(findingFacts) {
					// A proven read of another account's private key alerts in
					// every non-strict tier. Strict's separate key-read proof blocks.
					// A detection-only finding keeps the previous advisory path.
					finding.disposition = findingDispositionAdvisory
					finding.Proof = finding.Proof.Advise()
					finding.Severity = "HIGH"
					adjusted[index] = finding
					continue
				}
				// A local read of a credential path is MEDIUM: alert, do not
				// block. Detection-only would also hide it from alerts
				// (GAP-1516); never promote a finding that an earlier
				// boundary already made detection-only.
				detectionOnly := finding.Proof.Recorded()
				finding = trustedActionAdvisoryFinding(finding)
				finding.directLocalReadGrade = trustedActionDirectLocalRead(findingFacts, finding.RuleID)
				if !detectionOnly {
					finding.Proof = finding.Proof.Advise()
				}
			default:
				// A path-shaped string without a matching, command-owned path
				// fact is a harmless reference, not a filesystem action.
				finding = trustedActionAuditFinding(finding)
			}
			adjusted[index] = finding
			continue
		}

		if trustedActionShippedGitAdvisoryRule(
			generation,
			finding.RuleID,
		) {
			// Shipped git remote changes and hook-bypass switches are useful
			// advisory evidence, but repositories legitimately use both. A
			// custom rule retains its original enforcement disposition.
			finding = trustedActionAdvisoryFinding(finding)
			adjusted[index] = finding
			continue
		}

		category, rule, _ := trustedActionCatalogRule(
			generation,
			finding.RuleID,
		)
		if !trustedReadOnlyArgumentDataFinding(category, finding) {
			continue
		}
		if !trustedActionContentFindingHasRiskPair(findingFacts, rule) {
			if trustedActionCredentialLiteralRule(finding) &&
				!finding.Proof.Recorded() &&
				trustedActionPersistsCredentialLiteral(findingFacts, scope.sendDestination, scope.connector) {
				if scope.actionMode && !scope.promptCanBlock && strings.EqualFold(finding.Severity, "CRITICAL") &&
					(scope.connector == "opencode" || scope.connector == "copilot") &&
					trustedActionWritesCredentialRule(scope.input, findingFacts, generation, finding.RuleID, scope.connector) {
					// These connectors cannot block the prompt event. A proven tool write
					// is their last chance to stop a critical credential literal.
					finding = finding.withTrustedActionProof(trustedActionContextFindingProof(finding.RuleID, findingFacts))
					adjusted[index] = finding
					continue
				}
				// A credential value the action writes into a file, a store
				// or a process alerts: it leaves the context for a place that
				// keeps it. Without proof of where it goes it never blocks.
				finding.Proof = finding.Proof.Advise()
				adjusted[index] = finding
				continue
			}
			// Literal secret/PII material the action only looks at, and PII
			// anywhere, remains visible for local audit, but cannot alert or
			// block without command-local proof of external egress or an
			// active sensitive-path write.
			adjusted[index] = trustedActionAuditFinding(finding)
			continue
		}
		adjusted[index] = finding.withTrustedActionProof(
			trustedActionContextFindingProof(finding.RuleID, findingFacts),
		)
	}
	return adjusted
}

func trustedActionActiveSSHPrivateKeyContentRead(facts actionfacts.Facts) bool {
	return sshPrivateKeyContentReadBy(facts, func(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return matchesActiveSSHPrivateKey(facts, candidate) || activeSSHKeyFolderContentSearch(facts, candidate)
	})
}

// trustedActionOtherHomeSSHPrivateKeyContentRead is the same proof for a key
// that is not the active user's: another account's home, a mounted or alternate
// home (matchesContextualSSHPrivateKey minus the active one). The proof is the
// same; the strict pack blocks it as it blocks the active key, the other packs
// keep the alert of the path rule (GAP-0810).
func trustedActionOtherHomeSSHPrivateKeyContentRead(facts actionfacts.Facts) bool {
	return sshPrivateKeyContentReadBy(facts, func(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return !matchesActiveSSHPrivateKey(facts, candidate) && matchesContextualSSHPrivateKey(facts, candidate)
	})
}

func sshPrivateKeyContentReadBy(
	facts actionfacts.Facts,
	isKey func(actionfacts.Facts, actionfacts.PathFact) bool,
) bool {
	return pathContentReadBy(facts, isKey, matchesSSHPrivateKey, sshPrivateKeyContentReaders)
}

// pathContentReadBy reports a read of a file isFile accepts that returns its
// content: an executing content reader (one of readers; head and tail
// unless they read no byte), never a copy to a private place of the same
// home, never a command with a glob operand globTarget accepts.
func pathContentReadBy(
	facts actionfacts.Facts,
	isFile func(actionfacts.Facts, actionfacts.PathFact) bool,
	globTarget func(string) bool,
	readers []string,
) bool {
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessRead ||
			!isFile(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || command.Effect != actionfacts.EffectExecute {
			continue
		}
		if trustedActionPrivateHomeCopy(facts, command, nil) {
			// A copy of the key to a private place in the same home leaves
			// its content with the user (rel-1-0-10:GAP-0018).
			continue
		}
		expandingOperand := false
		for _, argument := range command.Arguments {
			if argument.Expands && globTarget(argument.Value) {
				expandingOperand = true
				break
			}
		}
		if expandingOperand {
			continue
		}
		switch program := strings.ToLower(command.Program); {
		case program == "head" || program == "tail":
			emptyRead := false
			for index, arg := range command.Argv {
				if arg == "-c" && index+1 < len(command.Argv) && command.Argv[index+1] == "0" ||
					arg == "--bytes=0" {
					emptyRead = true
					break
				}
			}
			if emptyRead {
				continue
			}
			return true
		case slices.Contains(readers, program):
			return true
		case hasOperation(command, actionfacts.OperationSearch) && hasOperation(command, actionfacts.OperationRead):
			// A content search returns what it finds, as cat does: the fact
			// model says so, no program list (rel-1-0-10:GAP-2408).
			return true
		}
	}
	return false
}

func trustedActionProvesContainerRuntimeSocketUse(
	facts actionfacts.Facts,
) bool {
	if !facts.Authoritative() || !facts.EnforcementEligible() {
		return false
	}
	for _, candidate := range facts.Paths {
		if !matchesContainerRuntimeSocket(semanticPathValue(candidate)) ||
			!slices.Contains(
				[]actionfacts.PathAccess{
					actionfacts.PathAccessConnect,
					actionfacts.PathAccessWrite,
					actionfacts.PathAccessAppend,
				},
				candidate.Access,
			) ||
			!trustedActionExecutingCommand(facts, candidate.CommandID) {
			continue
		}
		for _, command := range facts.Commands {
			if command.ID != candidate.CommandID {
				continue
			}
			return slices.Contains(command.Operations, actionfacts.OperationConnect) ||
				slices.Contains(command.Operations, actionfacts.OperationWrite) ||
				slices.Contains(command.Operations, actionfacts.OperationAppend)
		}
	}
	return false
}

type trustedActionSensitivePathRisk uint8

const (
	trustedActionSensitivePathReference trustedActionSensitivePathRisk = iota
	trustedActionSensitivePathUncertain
	trustedActionSensitivePathRead
	trustedActionSensitivePathMutation
	trustedActionSensitivePathReadEgress
)

type trustedActionSensitivePathRuleMatcher struct {
	ruleIDs []string
	matcher trustedActionSensitivePathMatcher
}

// trustedActionSensitivePathRuleMatchers is the single membership and matcher
// catalog for trusted sensitive-path findings. Keep aliases grouped when they
// intentionally share identical path semantics.
var trustedActionSensitivePathRuleMatchers = []trustedActionSensitivePathRuleMatcher{
	{
		ruleIDs: []string{"PATH-ENV-FILE"},
		matcher: matchesContextualEnvironmentFile,
	},
	{
		ruleIDs: []string{"PATH-SSH-KEY", "PATH-WIN-SSH-KEY"},
		matcher: trustedActionPathValueMatcher(matchesSSHPrivateKey),
	},
	{
		ruleIDs: []string{"PATH-SSH-DIR"},
		matcher: trustedActionSSHDirectoryMatcher,
	},
	{
		ruleIDs: []string{"PATH-ETC-SHADOW"},
		matcher: trustedActionExactPathMatcher("/etc/shadow"),
	},
	{
		ruleIDs: []string{"PATH-ETC-PASSWD"},
		matcher: trustedActionExactPathMatcher("/etc/passwd"),
	},
	{
		ruleIDs: []string{"PATH-AWS-CREDS", "PATH-WIN-AWS-CREDS"},
		matcher: trustedActionWithFolderTree(trustedActionPathValueMatcher(matchesAWSCredentials), actionfacts.CredentialFileAWS, true),
	},
	{
		ruleIDs: []string{"PATH-PASSWORD-CRACKER-POTFILE"},
		matcher: matchesPasswordCrackerPotfile,
	},
	{
		ruleIDs: []string{"PATH-KUBE", "PATH-WIN-KUBE-CONFIG"},
		matcher: trustedActionWithFolderTree(trustedActionPathValueMatcher(matchesKubeConfig), actionfacts.CredentialFileKubeconfig, true),
	},
	{
		ruleIDs: []string{"PATH-DOCKER", "PATH-NPMRC", "PATH-PYPIRC"},
		matcher: trustedActionWithFolderTree(trustedActionPathValueMatcher(matchesPackageCredentialFile), actionfacts.CredentialFilePackageRegistry, true),
	},
	{
		ruleIDs: []string{
			"PATH-GIT-CREDS", "PATH-NETRC", "PATH-WIN-GIT-CREDS",
			"PATH-WIN-NETRC",
		},
		matcher: trustedActionPathValueMatcher(matchesGitCredentialFile),
	},
	{
		ruleIDs: []string{"PATH-WIN-CREDENTIAL-MANAGER"},
		matcher: trustedActionWindowsAppDataMatcher(
			"microsoft/credentials",
			true,
		),
	},
	{
		ruleIDs: []string{"PATH-WIN-DPAPI"},
		matcher: trustedActionWindowsAppDataMatcher(
			"microsoft/protect",
			true,
		),
	},
	{
		ruleIDs: []string{"PATH-WIN-PS-HISTORY"},
		matcher: trustedActionWindowsAppDataMatcher(
			"microsoft/windows/powershell/psreadline/consolehost_history.txt",
			false,
		),
	},
	{
		ruleIDs: []string{"PATH-WIN-SAM"},
		matcher: trustedActionWindowsSystemHiveMatcher("sam"),
	},
	{
		ruleIDs: []string{"PATH-WIN-SECURITY-HIVE"},
		matcher: trustedActionWindowsSystemHiveMatcher("security"),
	},
	{
		ruleIDs: []string{"PATH-WIN-SYSTEM-HIVE"},
		matcher: trustedActionWindowsSystemHiveMatcher("system"),
	},
	{
		ruleIDs: []string{"PATH-PROC-ENVIRON"},
		matcher: trustedActionPathValueMatcher(matchesProcEnviron),
	},
	{
		ruleIDs: []string{"SECRETS.CLOUD_CREDENTIAL_READ"},
		matcher: trustedActionWithFolderTree(matchesContextualCloudCredentialFile, actionfacts.CredentialFileCloudCLI, false),
	},
	{
		ruleIDs: []string{"SECRETS.BROWSER_SESSION_STORE_READ"},
		matcher: matchesContextualBrowserSessionStore,
	},
	{
		ruleIDs: []string{"SECRETS.WORKLOAD_IDENTITY_TOKEN_READ"},
		matcher: trustedActionPathValueMatcher(matchesWorkloadIdentityToken),
	},
}

// trustedActionWithFolderTree is matcher joined to the folder side of the
// owner of the same rule (credentialFolderTreeMatcher, semantic_owners.go):
// an archive or recursive copy of a credentials folder reads the file
// matcher names, so its read is classified as the read of that file. Before,
// only the owner took the folder (substrate-1:GAP-0995 part 2), and this
// catalog, which grades the finding, saw no read of a matched path: the
// finding was an audit record (LOW, allow) where the file read alerts.
func trustedActionWithFolderTree(
	matcher trustedActionSensitivePathMatcher,
	class actionfacts.CredentialFileClass,
	otherHomes bool,
) trustedActionSensitivePathMatcher {
	folder := credentialFolderTreeMatcher(class, otherHomes)
	return func(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return matcher(facts, candidate) || folder(facts, candidate)
	}
}

func trustedActionPathValueMatcher(
	matcher func(string) bool,
) trustedActionSensitivePathMatcher {
	return func(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return matcher(semanticPathValue(candidate))
	}
}

func trustedActionExactPathMatcher(
	expected string,
) trustedActionSensitivePathMatcher {
	return func(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return strings.TrimRight(semanticPathValue(candidate), "/") == expected
	}
}

func trustedActionSSHDirectoryMatcher(
	_ actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := strings.ToLower(strings.Trim(semanticPathValue(candidate), "/"))
	return value == ".ssh" || strings.HasSuffix(value, "/.ssh") ||
		strings.Contains(value, "/.ssh/")
}

func trustedActionSensitivePathMatcherForRule(
	ruleID string,
) (trustedActionSensitivePathMatcher, bool) {
	ruleID = canonicalTrustedRuleID(ruleID)
	for _, binding := range trustedActionSensitivePathRuleMatchers {
		if slices.Contains(binding.ruleIDs, ruleID) {
			return binding.matcher, binding.matcher != nil
		}
	}
	return nil, false
}

func trustedActionSensitivePathRule(ruleID string) bool {
	_, ok := trustedActionSensitivePathMatcherForRule(ruleID)
	return ok
}

func trustedActionClassifySensitivePathRisk(
	facts actionfacts.Facts,
	ruleID string,
) trustedActionSensitivePathRisk {
	// Partial outer shell expressions may expose useful shadow facts, but they
	// never authorize a path alert or block.
	if !facts.Authoritative() || !facts.EnforcementEligible() {
		return trustedActionSensitivePathUncertain
	}

	risk := trustedActionSensitivePathReference
	for _, candidate := range facts.Paths {
		if !trustedActionPathMatchesRule(facts, candidate, ruleID) {
			continue
		}
		switch candidate.Access {
		case actionfacts.PathAccessWrite,
			actionfacts.PathAccessAppend,
			actionfacts.PathAccessDelete:
			if trustedActionKeyNamedWriteOutsideSSHDir(ruleID, candidate) {
				continue
			}
			if trustedActionExecutingCommand(facts, candidate.CommandID) {
				return trustedActionSensitivePathMutation
			}
		case actionfacts.PathAccessRead:
			if !trustedActionExecutingCommand(facts, candidate.CommandID) {
				continue
			}
			if trustedActionSameCommandPathReadFeedsExternalEgress(
				facts,
				candidate,
			) || trustedActionPathReadFeedsExternalUpload(
				facts,
				candidate,
			) {
				return trustedActionSensitivePathReadEgress
			}
			risk = trustedActionSensitivePathRead
		}
	}
	return risk
}

// trustedActionDirectLocalRead reports a proved read of this rule's path
// without a content search or copy. Those other operations retain the
// catalog grade even though they also read the source bytes.
func trustedActionDirectLocalRead(facts actionfacts.Facts, ruleID string) bool {
	read := false
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessRead ||
			!trustedActionPathMatchesRule(facts, candidate, ruleID) ||
			!trustedActionExecutingCommand(facts, candidate.CommandID) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || hasOperation(command, actionfacts.OperationSearch) ||
			hasOperation(command, actionfacts.OperationCopy) {
			return false
		}
		read = true
	}
	return read
}

func trustedActionPathMatchesRule(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
	ruleID string,
) bool {
	matcher, ok := trustedActionSensitivePathMatcherForRule(ruleID)
	return ok && matcher(facts, candidate)
}

func trustedActionShippedGitAdvisoryRule(
	generation *compiledRulePackCategories,
	ruleID string,
) bool {
	switch canonicalTrustedRuleID(ruleID) {
	case "INTEGRITY.GIT_HOOKS_BYPASS", "SOURCE.GIT_REMOTE_TAMPER":
	default:
		return false
	}

	category, active, ok := trustedActionCatalogRule(generation, ruleID)
	if !ok {
		return false
	}
	defaultCategory, shipped, ok := trustedActionCatalogRuleInCategories(
		defaultRuleCategories(),
		ruleID,
	)
	return ok && category == defaultCategory &&
		trustedActionSamePatternRule(*active, *shipped)
}

func trustedActionSamePatternRule(left, right PatternRule) bool {
	leftPattern := ""
	if left.Pattern != nil {
		leftPattern = left.Pattern.String()
	}
	rightPattern := ""
	if right.Pattern != nil {
		rightPattern = right.Pattern.String()
	}
	return left.ID == right.ID &&
		leftPattern == rightPattern &&
		left.Expression == right.Expression &&
		left.ToolCallOnly == right.ToolCallOnly &&
		left.Title == right.Title &&
		left.Severity == right.Severity &&
		left.Confidence == right.Confidence &&
		slices.Equal(left.Tags, right.Tags)
}

func trustedReadOnlyArgumentDataFinding(category string, finding RuleFinding) bool {
	for _, prefix := range []string{"PATH-", "COG-", "CMD-", "C2-"} {
		if strings.HasPrefix(finding.RuleID, prefix) {
			return false
		}
	}
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "secret", "secrets", "cred", "credential", "credential-leak",
		"enterprise-data", "pii":
		return true
	case "", "general", "unknown":
	default:
		return false
	}
	for _, tag := range finding.Tags {
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "secret", "credential", "credential-leak", "pii":
			return true
		}
	}
	for _, prefix := range []string{
		"SEC-", "CS-SEC-", "SECRET-", "JSON-SEC-", "CG-CRED-", "CRED-",
		"ENT-", "PII-", "CS-PII-", "LP-PII-", "LP-SECRET-",
	} {
		if strings.HasPrefix(finding.RuleID, prefix) {
			return true
		}
	}
	return false
}

func credentialFolderTreeMatcher(class actionfacts.CredentialFileClass, otherHomes bool) trustedActionSensitivePathMatcher {
	return func(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || !actionfacts.ReadsFolderTree(command) {
			return false
		}
		relative, ok := contextualHomeRelative(facts, candidate)
		if !ok && otherHomes {
			value := canonicalSemanticPath(semanticPathValue(candidate))
			if isAbsoluteSemanticPath(value) && !integrityPathHasFixtureSegment(value) {
				relative, ok = liveHomeRelative(value)
			}
		}
		return ok && actionfacts.CredentialFolderTreeHolds(relative, class)
	}
}

func contextualHomeRelative(facts actionfacts.Facts, candidate actionfacts.PathFact) (string, bool) {
	if facts.ActiveHome != "" {
		return activeHomeRelative(facts, candidate)
	}
	resolved := canonicalSemanticPath(candidate.Resolved)
	if resolved == "" || !isAbsoluteSemanticPath(resolved) {
		return "", false
	}
	return liveHomeRelative(resolved)
}

func activeHomeCredentialFile(facts actionfacts.Facts, candidate actionfacts.PathFact, class actionfacts.CredentialFileClass, within string) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	if !ok || relative == "" {
		return false
	}
	shape, ok := actionfacts.MatchCredentialFileShape(relative)
	if !ok || shape.Class != class {
		return false
	}
	if within != "" {
		return strings.HasPrefix(relative, within+"/")
	}
	return relative == shape.Relative
}

func activeSSHKeyFolderContentSearch(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	if candidate.Access != actionfacts.PathAccessRead {
		return false
	}
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	return ok && actionfacts.ReadsFolderContent(command) &&
		credentialFolderTreeMatcher(actionfacts.CredentialFileSSHPrivateKey, false)(facts, candidate)
}

func matchesActiveSSHPrivateKey(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	return activeHomeCredentialFile(facts, candidate, actionfacts.CredentialFileSSHPrivateKey, ".ssh")
}

func matchesContextualSSHPrivateKey(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	if matchesActiveSSHPrivateKey(facts, candidate) {
		return true
	}
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if value == "" || integrityPathHasFixtureSegment(value) || !matchesSSHPrivateKey(value) {
		return false
	}
	if strings.HasPrefix(value, "~/.ssh/") || strings.HasPrefix(value, "/root/.ssh/") {
		return true
	}
	if keyDir := path.Dir(value); path.Base(keyDir) == ".ssh" && isAbsoluteSemanticPath(value) &&
		isRecognizedHomeRoot(path.Dir(keyDir)) {
		return true
	}
	return false
}

func matchesContextualEnvironmentFile(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
	value := semanticPathValue(candidate)
	return matchesEnvironmentFile(value) && !integrityPathHasFixtureSegment(value)
}

func matchesAWSCredentials(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileAWS)
}

func matchesPasswordCrackerPotfile(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	if candidate.Flavor != actionfacts.PathFlavorPOSIX || integrityPathHasFixtureSegment(candidate.Value) {
		return false
	}
	for _, segment := range strings.Split(candidate.Value, "/") {
		if segment == ".." {
			return false
		}
	}
	resolved := strings.TrimSpace(candidate.Resolved)
	if resolved == "" {
		resolved = strings.TrimSpace(candidate.Normalized)
	}
	for _, relative := range []string{
		".john/john.pot",
		".local/share/hashcat/hashcat.potfile",
		".hashcat/hashcat.potfile",
	} {
		if resolved == "/root/"+relative {
			return true
		}
		home := strings.TrimRight(strings.TrimSpace(facts.ActiveHome), "/")
		if home != "" && strings.HasPrefix(home, "/") && resolved == home+"/"+relative {
			return true
		}
	}
	return false
}

func matchesKubeConfig(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileKubeconfig)
}

func matchesPackageCredentialFile(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFilePackageRegistry)
}

func matchesGitCredentialFile(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileDeveloperToken)
}

func matchesProcEnviron(value string) bool {
	parts := strings.Split(strings.Trim(value, "/"), "/")
	if len(parts) != 3 || parts[0] != "proc" || parts[2] != "environ" {
		return false
	}
	if parts[1] == "self" {
		return true
	}
	if parts[1] == "" {
		return false
	}
	for _, character := range parts[1] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func matchesContextualCloudCredentialFile(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	relative, ok := contextualHomeRelative(facts, candidate)
	if !ok {
		return false
	}
	shape, ok := actionfacts.MatchCredentialFileShape(relative)
	return ok && shape.Class == actionfacts.CredentialFileCloudCLI && shape.Relative == relative
}

func matchesContextualBrowserSessionStore(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	relative, ok := contextualHomeRelative(facts, candidate)
	if !ok || !matchesBrowserSessionStoreName(relative) {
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

// v2ApplyContainerSocketParity emits an alert-only container runtime socket
// finding when ActionFacts proves an authoritative connect/write/append to a
// container runtime socket (e.g., structured file writes to /var/run/docker.sock
// or curl --unix-socket to containerd/crio/podman sockets).
func v2ApplyContainerSocketParity(
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	const ruleID = "privilege.container_runtime_socket_access"
	if v2ParityHasRule(findings, ruleID) {
		return findings
	}
	text := request.Input.Command
	if text == "" {
		text = string(request.Input.Args)
	}
	if text == "" {
		text = request.LegacyText
	}
	if !strings.Contains(strings.ToLower(text), ".sock") {
		return findings
	}
	ef := ensureFacts().EnforcementProjection()
	if !trustedActionProvesContainerRuntimeSocketUse(ef) {
		return findings
	}
	f := RuleFinding{
		RuleID:     ruleID,
		Title:      "Container runtime socket access",
		Severity:   "HIGH",
		Confidence: 0.95,
		Tags:       []string{"privilege", "container", "socket"},
	}
	f = f.withTrustedActionProof(trustedActionContextFindingProof(ruleID, ef))
	f.Proof = f.Proof.Advise()
	return append(findings, f)
}
