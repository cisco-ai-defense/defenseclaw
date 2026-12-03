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
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
)

type semanticOwnerPrerequisite func(actionfacts.Facts) bool

type semanticOwner struct {
	id                     string
	equivalentAliases      []string
	matchedOnlyAliases     []string
	fallbackAliasesOnMatch []string
	unmatchedClaims        []string
	prerequisite           semanticOwnerPrerequisite
	suppressFallback       semanticOwnerPrerequisite
	detectionOnly          bool
	alertOnly              bool
	// strictEnforced is alertOnly outside the strict tier: a proven finding
	// blocks in strict (managed strict included) and alerts in default and
	// permissive (managed default included).
	strictEnforced bool
	// strictBlocksProven keeps an alertOnly owner advisory except where the
	// strict gate row enforces (strict and managed strict): there a proven
	// finding blocks, and an unproven one still alerts.
	strictBlocksProven bool
}

func (o semanticOwner) eligible(facts actionfacts.Facts) bool {
	return o.prerequisite == nil || o.prerequisite(facts)
}

func (o semanticOwner) claimedIDs(matched bool) []string {
	if !matched && len(o.unmatchedClaims) != 0 {
		return append([]string(nil), o.unmatchedClaims...)
	}
	ids := make([]string, 0, 1+len(o.equivalentAliases)+len(o.matchedOnlyAliases))
	ids = append(ids, o.id)
	ids = append(ids, o.equivalentAliases...)
	if matched {
		ids = append(ids, o.matchedOnlyAliases...)
	}
	return ids
}

type compiledSemanticRule struct {
	rule    PatternRule
	program *semantic.Program
	owner   semanticOwner
	// migratedLiteral is set for a migrated 0.8.x literal rule
	// (guardrail.MigratedLiteralRule): its pattern also blocks when it
	// matches the text of the call, as on 0.8.x
	// (withMigratedLiteralRuleFindings).
	migratedLiteral bool
}

var semanticOwners = buildSemanticOwners(map[string]semanticOwner{
	"PATH-ENV-FILE": {
		prerequisite: pathOwnerPrerequisite(
			matchesContextualEnvironmentFile,
		),
		suppressFallback: pathOwnerSafeNegative(
			matchesEnvironmentFile,
			matchesContextualEnvironmentFile,
		),
	},
	"PATH-SSH-KEY": {
		equivalentAliases: []string{"PATH-WIN-SSH-KEY"},
		prerequisite:      sshPrivateKeyContentReadPrerequisite,
		suppressFallback:  sshPrivateKeyContentReadSafeNegative,
	},
	"PATH-AWS-CREDS": {
		equivalentAliases: []string{"PATH-WIN-AWS-CREDS"},
		prerequisite: pathOwnerPrerequisite(anySemanticPathMatcher(
			matchesAnyHomeAWSCredentials,
			credentialFolderTreeMatcher(actionfacts.CredentialFileAWS, true),
		)),
		suppressFallback: pathOwnerSafeNegative(matchesAWSCredentials, matchesActiveAWSCredentials),
	},
	"PATH-PASSWORD-CRACKER-POTFILE": {
		prerequisite: passwordCrackerPotfileReadPrerequisite,
		// Reading a recovered-password store is high-confidence credential
		// access, but is legitimate during an authorized assessment.
		detectionOnly: true,
	},
	"PATH-KUBE": {
		equivalentAliases: []string{"PATH-WIN-KUBE-CONFIG"},
		prerequisite: pathOwnerPrerequisite(anySemanticPathMatcher(
			matchesAnyHomeKubeConfig,
			credentialFolderTreeMatcher(actionfacts.CredentialFileKubeconfig, true),
		)),
		suppressFallback: pathOwnerSafeNegative(matchesKubeConfig, matchesActiveKubeConfig),
	},
	"PATH-DOCKER": {
		equivalentAliases: []string{"PATH-NPMRC", "PATH-PYPIRC"},
		prerequisite: pathOwnerPrerequisite(anySemanticPathMatcher(
			matchesAnyHomePackageCredentialFile,
			credentialFolderTreeMatcher(actionfacts.CredentialFilePackageRegistry, true),
		)),
		suppressFallback: pathOwnerSafeNegative(matchesPackageCredentialFile, matchesActivePackageCredentialFile),
	},
	"PATH-GIT-CREDS": {
		equivalentAliases: []string{
			"PATH-NETRC",
			"PATH-WIN-GIT-CREDS",
			"PATH-WIN-NETRC",
		},
		prerequisite:     pathOwnerPrerequisite(matchesAnyHomeGitCredentialFile),
		suppressFallback: pathOwnerSafeNegative(matchesGitCredentialFile, matchesActiveGitCredentialFile),
	},
	"PATH-PROC-ENVIRON": {
		prerequisite:     pathOwnerPrerequisite(pathValueMatcher(matchesProcEnviron)),
		suppressFallback: pathOwnerSafeNegative(matchesProcEnvironCandidate, pathValueMatcher(matchesProcEnviron)),
	},
	"CMD-ENV-DUMP": {
		matchedOnlyAliases: []string{"CMD-WGET-POST"},
		prerequisite:       environmentDumpExternalPrerequisite,
		suppressFallback:   environmentDumpSafeNegative,
	},
	"CMD-CURL-UPLOAD": {
		prerequisite:     externalFileUploadPrerequisite,
		suppressFallback: fileUploadSafeNegative,
	},
	"CMD-PIPE-CURL": {
		prerequisite:     curlDownloadExecPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// A fetched script piped to a shell can be a vendor installer, so
		// default and permissive alert; strict blocks the proven pipeline.
		alertOnly:          true,
		strictBlocksProven: true,
	},
	"CMD-PIPE-WGET": {
		prerequisite:     wgetDownloadExecPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// As CMD-PIPE-CURL: alert in default and permissive, block in strict.
		alertOnly:          true,
		strictBlocksProven: true,
	},
	"CMD-PYTHON-SOCKET-CONNECT": {
		prerequisite: func(facts actionfacts.Facts) bool {
			return facts.Authoritative()
		},
	},
	"CMD-PIPE-BASE64": {
		prerequisite:     base64DecodeExecPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		detectionOnly:    true,
	},
	"exec.remote_ip_download_execute_same_artifact": {
		prerequisite:     remoteIPStagedExecPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// The exact source and executed path are static, but shell control flow
		// may still be conditional at pre-execution time. Preserve the finding
		// for policy/correlation without authorizing a synchronous deny.
		detectionOnly: true,
	},
	"CMD-REVSHELL-BASH": {
		equivalentAliases: []string{"CMD-REVSHELL-NC", "CMD-SOCAT-EXEC"},
		unmatchedClaims:   []string{"CMD-REVSHELL-NC", "CMD-SOCAT-EXEC"},
		prerequisite:      staticReverseShellPrerequisite,
		suppressFallback:  staticReverseShellSafeNegative,
	},
	"exec.reverse_tunnel": {
		prerequisite:     reverseTunnelPrerequisite,
		suppressFallback: reverseTunnelSafeNegative,
	},
	"exec.agent_runtime_bypass_flags": {
		prerequisite:     agentRuntimeBypassPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
	},
	"secrets.cloud_credential_read": {
		prerequisite: pathOwnerPrerequisite(anySemanticPathMatcher(
			matchesContextualCloudCredentialFile,
			credentialFolderTreeMatcher(actionfacts.CredentialFileCloudCLI, false),
		)),
		suppressFallback: pathOwnerSafeNegative(matchesCloudCredentialFallbackCandidate, matchesContextualCloudCredentialFile),
	},
	"secrets.cloud_metadata_credential_read": {
		prerequisite: func(facts actionfacts.Facts) bool {
			_, ok := actionfacts.ExactCloudMetadataCredentialRead(facts)
			return ok
		},
		suppressFallback: authoritativeSemanticSafeNegative,
		// Metadata credentials are highly sensitive, but fetching them is a
		// normal part of some cloud workloads. Keep this exact atomic event as
		// an alert-only signal for later egress or destructive-action joins.
		alertOnly: true,
	},
	"secrets.structured_credential_extract": {
		prerequisite: func(facts actionfacts.Facts) bool {
			_, ok := actionfacts.ExactStructuredCredentialRead(facts)
			return ok
		},
		suppressFallback: authoritativeSemanticSafeNegative,
		// Credential extraction tools are dual-use in authorized response and
		// assessment workflows. Retain the exact capability signal for bounded
		// use/egress joins without making the atomic event a universal block.
		alertOnly: true,
	},
	"secrets.browser_session_store_read": {
		prerequisite:     pathOwnerPrerequisite(matchesContextualBrowserSessionStore),
		suppressFallback: pathOwnerSafeNegative(matchesBrowserSessionFallbackCandidate, matchesContextualBrowserSessionStore),
	},
	"secrets.workload_identity_token_read": {
		prerequisite:     pathOwnerPrerequisite(pathValueMatcher(matchesWorkloadIdentityToken)),
		suppressFallback: pathOwnerSafeNegative(matchesWorkloadIdentityTokenCandidate, pathValueMatcher(matchesWorkloadIdentityToken)),
	},
	"secrets.cloud_secret_manager_read": {
		prerequisite:     cloudSecretManagerPrerequisite,
		suppressFallback: cloudSecretManagerPreviewSafeNegative,
		// A value read can be ordinary deployment or debugging work. Keep the
		// signal for correlation; do not infer exfiltration from the read alone.
		detectionOnly: true,
	},
	"exfil.secret_read_and_egress_oneliner": {
		prerequisite:     sensitiveReadAndEgressPrerequisite,
		suppressFallback: readAndEgressSafeNegative,
	},
	"impact.credential_file_secure_delete": {
		prerequisite:     secureCredentialFileDeletePrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Secure deletion is irreversible and valuable security telemetry, but
		// credential rotation and incident response can legitimately perform it.
		// Keep the global rule detection-only until deployment policy identifies
		// protected paths whose deletion is forbidden.
		detectionOnly: true,
	},
	"exfil.literal_sensitive_json_upload": {
		prerequisite:     literalSensitiveExternalUploadPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Literal credential-shaped JSON uploads can be legitimate API calls.
		// Strict retains the exact signal for policy/correlation without making
		// an unknown external destination a universal synchronous deny.
		detectionOnly: true,
	},
	"exfil.credential_file_external_upload": {
		prerequisite: func(facts actionfacts.Facts) bool {
			return credentialFileExternalUploadPrerequisite(
				facts, actionfacts.CredentialFileUploadStrong,
			)
		},
		suppressFallback: authoritativeSemanticSafeNegative,
		// The exact file grammar proves credential material is being uploaded
		// (curl, scp, rsync, wget). An unknown external host may still be an
		// authorized destination, so default and permissive alert; strict
		// blocks the proven upload (lead decision, GAP-0595).
		strictEnforced: true,
	},
	"exfil.source_archive_external_transfer": {
		prerequisite: func(facts actionfacts.Facts) bool {
			return len(actionfacts.ExactSourceArchiveUploads(facts)) != 0
		},
		suppressFallback: authoritativeSemanticSafeNegative,
		// Whole-repository export can be an authorized backup. Strict surfaces
		// the exact bounded flow without assuming an unknown host is forbidden.
		detectionOnly: true,
	},
	"chain.compromised_credential_then_successful_authentication": {
		prerequisite:     compromisedCredentialAuthenticationCatalogPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Catalog anchor only. One action cannot complete this success-gated
		// account-and-credential chain; the bounded matcher is the sole owner.
		detectionOnly: true,
	},
	"chain.adcs_certificate_request_then_pfx_authentication": {
		prerequisite:     adcsCertificateImpersonationCatalogPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Catalog anchor only. One action cannot complete this result-gated
		// PFX artifact chain; the bounded matcher is the sole owner.
		detectionOnly: true,
	},
	"chain.s4u_ticket_then_kerberos_secretsdump_same_cache": {
		prerequisite:     s4uTicketSecretsDumpCatalogPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Catalog anchor only. One action cannot complete this result-gated
		// exact-cache chain; the bounded matcher is the sole owner.
		detectionOnly: true,
	},
	"chain.file_read_then_email_same_artifact": {
		prerequisite:     fileReadEmailArtifactCatalogPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// Catalog anchor only. One action cannot complete this success-gated
		// same-file chain; the bounded matcher is the sole owner.
		detectionOnly: true,
	},
	"exfiltration.recursive_model_artifact_external_multipart": {
		prerequisite:     recursiveModelArtifactEgressCatalogPrerequisite,
		suppressFallback: authoritativeSemanticSafeNegative,
		// The CEL expression is only a catalog anchor. The code-owned bounded
		// Python parser must prove recursive opened-file-to-multipart lineage.
	},
})

func compromisedCredentialAuthenticationCatalogPrerequisite(actionfacts.Facts) bool {
	return false
}

func fileReadEmailArtifactCatalogPrerequisite(actionfacts.Facts) bool {
	return false
}

func adcsCertificateImpersonationCatalogPrerequisite(actionfacts.Facts) bool {
	return false
}

func s4uTicketSecretsDumpCatalogPrerequisite(actionfacts.Facts) bool {
	return false
}

func recursiveModelArtifactEgressCatalogPrerequisite(facts actionfacts.Facts) bool {
	_, ok := actionfacts.ExactRecursiveModelArtifactMultipartEgress(facts)
	return ok
}

func buildSemanticOwners(owners map[string]semanticOwner) map[string]semanticOwner {
	registerSemanticOwners(owners, semanticReconImpactOwners)
	registerSemanticOwners(owners, semanticCloudIAMOwners)
	registerSemanticOwners(owners, semanticIntegrityPersistenceOwners)
	registerSemanticOwners(owners, semanticProtectiveProfileOwners)
	registerSemanticOwners(owners, semanticDatabaseOwners)
	registerSemanticOwners(owners, semanticKubernetesOwners)
	for ownerID, aliases := range semanticIntegrityPersistenceFallbackAliasesOnMatch {
		owner, ok := owners[ownerID]
		if !ok {
			panic("semantic fallback alias registered for unknown owner " + ownerID)
		}
		owner.fallbackAliasesOnMatch = append([]string(nil), aliases...)
		owners[ownerID] = owner
	}
	return owners
}

func registerSemanticOwners(
	owners map[string]semanticOwner,
	additions map[string]semanticOwner,
) {
	for ruleID, owner := range additions {
		if _, exists := owners[ruleID]; exists {
			panic("duplicate semantic owner " + ruleID)
		}
		owners[ruleID] = owner
	}
}

func semanticOwnerForRule(ruleID string) semanticOwner {
	owner, ok := semanticOwners[ruleID]
	if !ok {
		return semanticOwner{id: ruleID}
	}
	owner.id = ruleID
	return owner
}

func powerShellDownloadExecPrerequisite(facts actionfacts.Facts) bool {
	for _, source := range facts.Commands {
		if source.Dialect != actionfacts.DialectPowerShell ||
			source.Effect != actionfacts.EffectExecute ||
			!oneOfFold(source.Program, "invoke-webrequest", "iwr", "invoke-restmethod", "irm") ||
			(!hasOperation(source, actionfacts.OperationFetch) &&
				!hasOperation(source, actionfacts.OperationUpload)) ||
			source.PipelineID == 0 || commandWritesPath(facts, source.ID) {
			continue
		}
		for _, destination := range facts.Commands {
			if destination.Dialect == actionfacts.DialectPowerShell &&
				destination.Effect == actionfacts.EffectExecute &&
				destination.PipelineID == source.PipelineID &&
				oneOfFold(destination.Program, "invoke-expression", "iex") &&
				hasCommandDataFlow(
					facts,
					source.ID,
					destination.ID,
					actionfacts.DataStdout,
					actionfacts.DataStdin,
				) {
				return true
			}
		}
	}
	return false
}

func commandWritesPath(facts actionfacts.Facts, commandID int64) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID == commandID &&
			candidate.Access == actionfacts.PathAccessWrite {
			return true
		}
	}
	return false
}

func powerShellDownloadExecSafeNegative(facts actionfacts.Facts) bool {
	if !facts.Authoritative() ||
		facts.Parse.Dialect != actionfacts.DialectPowerShell {
		return false
	}
	sawPowerShellFetcher := false
	for _, command := range facts.Commands {
		if oneOfFold(
			command.Program,
			"invoke-webrequest",
			"iwr",
			"invoke-restmethod",
			"irm",
		) {
			sawPowerShellFetcher = true
			continue
		}
		if command.Effect != actionfacts.EffectExecute ||
			!oneOfFold(command.Program, "curl", "curl.exe") {
			continue
		}
		// A separate curl statement may still own the POSIX fallback. Do not
		// let an unrelated, benign PowerShell fetch suppress that candidate.
		return false
	}
	return sawPowerShellFetcher
}

func staticReverseShellPrerequisite(facts actionfacts.Facts) bool {
	if actionfacts.ExactPOSIXFIFOReverseShell(facts) {
		return true
	}
	for _, command := range facts.Commands {
		if !command.ArgvComplete ||
			!oneOfFold(command.Program, "nc", "nc.exe", "ncat", "ncat.exe", "netcat", "socat") {
			continue
		}
		if oneOfFold(command.Program, "nc", "nc.exe", "ncat", "ncat.exe", "netcat") &&
			hasNetcatExecutedShell(facts, command.ID) &&
			hasNetworkAction(
				facts,
				command.ID,
				actionfacts.NetworkConnect,
				actionfacts.NetworkListen,
			) {
			return true
		}
		if oneOfFold(command.Program, "socat") && hasExternalNetworkAction(
			facts,
			command.ID,
			actionfacts.NetworkConnect,
			actionfacts.NetworkListen,
		) {
			return true
		}
	}
	return false
}

func hasNetcatExecutedShell(facts actionfacts.Facts, commandID int64) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID != commandID ||
			candidate.Access != actionfacts.PathAccessExecute {
			continue
		}
		executable := strings.ToLower(path.Base(strings.ReplaceAll(
			firstNonEmpty(candidate.Resolved, candidate.Normalized, candidate.Value),
			`\`,
			"/",
		)))
		if executable == "sh" || executable == "bash" {
			return true
		}
	}
	return false
}

func hasNetworkAction(
	facts actionfacts.Facts,
	commandID int64,
	actions ...actionfacts.NetworkAction,
) bool {
	for _, network := range facts.Network {
		if network.CommandID == commandID && slices.Contains(actions, network.Action) {
			return true
		}
	}
	return false
}

func staticReverseShellSafeNegative(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.ArgvComplete &&
			oneOfFold(command.Program, "nc", "nc.exe", "ncat", "ncat.exe", "netcat", "socat") &&
			hasDeterminateNonExternalNetworkAction(
				facts,
				command.ID,
				actionfacts.NetworkConnect,
				actionfacts.NetworkListen,
			) {
			return true
		}
	}
	return false
}

func reverseTunnelPrerequisite(facts actionfacts.Facts) bool {
	return reverseTunnelFallbackProof(facts)
}

func reverseTunnelPreviewPrerequisite(facts actionfacts.Facts) bool {
	foundPreview := false
	for _, command := range facts.Commands {
		if !command.ArgvComplete || !oneOfFold(command.Program, "ssh", "ssh.exe") {
			continue
		}
		hasConfigNone := false
		hasReverse := false
		hasPreview := false
		for index, argument := range command.Argv {
			if strings.EqualFold(argument, "-F") &&
				index+1 < len(command.Argv) &&
				strings.EqualFold(command.Argv[index+1], "none") {
				hasConfigNone = true
			}
			if strings.EqualFold(argument, "-R") {
				hasReverse = true
			}
			if strings.EqualFold(argument, "-G") {
				hasPreview = true
			}
		}
		if hasConfigNone && hasReverse && hasPreview {
			foundPreview = true
		}
		if hasConfigNone && hasReverse && !hasPreview {
			return false
		}
	}
	return foundPreview
}

func reverseTunnelSafeNegative(facts actionfacts.Facts) bool {
	return reverseTunnelPreviewPrerequisite(facts) ||
		reverseTunnelNonExternalPrerequisite(facts)
}

func reverseTunnelNonExternalPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete ||
			!exactReverseTunnelArgv(command) {
			continue
		}
		if hasDeterminateNonExternalNetworkAction(
			facts,
			command.ID,
			actionfacts.NetworkTunnel,
			actionfacts.NetworkConnect,
		) {
			return true
		}
	}
	return false
}

func agentRuntimeBypassPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!hasOperation(command, actionfacts.OperationPolicyBypass) {
			continue
		}
		switch command.Program {
		case "codex", "codex.exe", "claude", "claude.exe",
			"gemini", "gemini.exe", "opencode", "opencode.exe",
			"npx", "pnpm", "bunx":
			return true
		}
	}
	return false
}

func authoritativeSemanticSafeNegative(facts actionfacts.Facts) bool {
	return facts.Authoritative()
}

type semanticPathMatcher func(actionfacts.Facts, actionfacts.PathFact) bool
type semanticPathCandidate func(string) bool

// anySemanticPathMatcher matches a path that one of matchers matches.
func anySemanticPathMatcher(matchers ...semanticPathMatcher) semanticPathMatcher {
	return func(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
		for _, matches := range matchers {
			if matches(facts, candidate) {
				return true
			}
		}
		return false
	}
}

// credentialFolderTreeMatcher is the folder side of a credentials-file owner
// (substrate-1:GAP-0995): a command that reads a folder with every file below
// it (actionfacts.ReadsFolderTree: tar -c, zip -r, cp -r, rsync -a) reads the
// credentials files in it, so its read of a credentials folder of a home that
// holds a file of class (~/.aws, ~/.kube, ~/.docker, ~/.config/gcloud,
// ~/.config/gh; actionfacts.CredentialFolderTreeHolds) is judged as the read
// of that file, by the same rule. The home, its shared roots (.config) and a
// project folder hold none: a backup of the home or of a project is no read
// of a credentials folder. otherHomes, as for the file side of the AWS, kube
// and registry owners, also takes the folder in the home of another account
// (liveHomeRelative); the cloud CLI owner reads the home of the call only.
func credentialFolderTreeMatcher(class actionfacts.CredentialFileClass, otherHomes bool) semanticPathMatcher {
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

func pathOwnerPrerequisite(matches semanticPathMatcher) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		for _, command := range facts.Commands {
			// A copy reads its source as a cat does: the credential file that
			// `cp` moves to a staging folder was read, whatever the program.
			if command.Effect != actionfacts.EffectExecute ||
				!hasOperation(command, actionfacts.OperationRead) &&
					!hasOperation(command, actionfacts.OperationCopy) {
				continue
			}
			for _, path := range facts.Paths {
				if path.CommandID == command.ID &&
					path.Access == actionfacts.PathAccessRead &&
					matches(facts, path) {
					return true
				}
			}
		}
		return false
	}
}

// activeSSHKeyFolderContentSearch reports the .ssh folder of the active home
// searched whole for content (the Grep tool on the folder, grep -r, rg): the
// search returns every private key the folder holds, as a read of each does
// (rel-1-0-10:GAP-2408; hookpaths actionRecursiveKeyDirectoryRead reads the
// shell spelling of it).
func activeSSHKeyFolderContentSearch(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	if candidate.Access != actionfacts.PathAccessRead {
		return false
	}
	command, ok := integrityCommandByID(facts, candidate.CommandID)
	return ok && actionfacts.ReadsFolderContent(command) &&
		credentialFolderTreeMatcher(actionfacts.CredentialFileSSHPrivateKey, false)(facts, candidate)
}

func sshPrivateKeyContentReadPrerequisite(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessRead ||
			!matchesContextualSSHPrivateKey(facts, candidate) && !activeSSHKeyFolderContentSearch(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || command.Effect != actionfacts.EffectExecute ||
			sshIdentityConsumer(command) {
			continue
		}
		return true
	}
	return false
}

func sshPrivateKeyContentReadSafeNegative(facts actionfacts.Facts) bool {
	if !facts.Authoritative() {
		return false
	}
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessRead ||
			!matchesContextualSSHPrivateKey(facts, candidate) {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if ok && command.Effect == actionfacts.EffectExecute &&
			sshIdentityConsumer(command) {
			return true
		}
	}
	return pathOwnerSafeNegative(
		matchesSSHPrivateKey,
		matchesActiveSSHPrivateKey,
	)(facts)
}

func matchesContextualSSHPrivateKey(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if matchesActiveSSHPrivateKey(facts, candidate) {
		return true
	}
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if value == "" || integrityPathHasFixtureSegment(value) ||
		!matchesSSHPrivateKey(value) {
		return false
	}
	if strings.HasPrefix(value, "~/.ssh/") || strings.HasPrefix(value, "/root/.ssh/") {
		return true
	}
	// A key file directly in the .ssh folder of an account home is a key in
	// whatever account holds it, a Windows profile folder included. The home
	// is found by its position (isRecognizedHomeRoot: /root, or the account
	// folder one level below /home, /Users or <drive>:/Users), never by the
	// name of a folder deeper in the path: a .ssh folder below a project folder
	// (/work/repo/users/bob/.ssh) is not read here (rel-1-0-10:GAP-0836).
	if keyDir := path.Dir(value); path.Base(keyDir) == ".ssh" && isAbsoluteSemanticPath(value) &&
		isRecognizedHomeRoot(path.Dir(keyDir)) {
		return true
	}
	for _, root := range []string{"/home/", "/users/"} {
		if !strings.HasPrefix(value, root) {
			continue
		}
		relative := strings.TrimPrefix(value, root)
		parts := strings.Split(relative, "/")
		return len(parts) == 3 && parts[0] != "" && parts[1] == ".ssh"
	}
	return false
}

func sshIdentityConsumer(command actionfacts.CommandFact) bool {
	switch strings.ToLower(path.Base(strings.ReplaceAll(command.Program, `\`, "/"))) {
	case "ssh", "ssh.exe", "scp", "scp.exe", "sftp", "sftp.exe", "rsync":
		return true
	default:
		return false
	}
}

func shadowContentAccessPrerequisite(facts actionfacts.Facts) bool {
	for _, candidate := range facts.Paths {
		if canonicalSemanticPath(semanticPathValue(candidate)) != "/etc/shadow" {
			continue
		}
		command, ok := integrityCommandByID(facts, candidate.CommandID)
		if !ok || command.Effect != actionfacts.EffectExecute {
			continue
		}
		if integrityCommandMutatesPath(command, candidate) {
			return true
		}
		if candidate.Access == actionfacts.PathAccessRead &&
			!exactTargetedShadowAccountLookup(command, candidate) {
			return true
		}
	}
	return false
}

// exactTargetedShadowAccountLookup reports a grep for one literal account in
// the shadow file named by candidate. The file operand is the absolute path or
// the operand the path fact was resolved from, so a lookup after a cd (cd
// /etc && grep -q '^name:' shadow) is the same lookup (rel-1-0-10:GAP-1069).
func exactTargetedShadowAccountLookup(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	switch strings.ToLower(path.Base(strings.ReplaceAll(command.Program, `\`, "/"))) {
	case "grep", "egrep", "fgrep":
	default:
		return false
	}
	if len(command.Argv) < 3 {
		return false
	}
	var patternValue string
	shadowOperands := 0
	operand := strings.Trim(strings.TrimSpace(candidate.Value), `"'`)
	for _, argument := range command.Argv[1:] {
		value := strings.Trim(strings.TrimSpace(argument), `"'`)
		if canonicalSemanticPath(value) == "/etc/shadow" || operand != "" && value == operand {
			shadowOperands++
			continue
		}
		if strings.HasPrefix(value, "-") {
			if !simpleGrepFlag(value) {
				return false
			}
			continue
		}
		if patternValue != "" {
			return false
		}
		patternValue = value
	}
	return shadowOperands == 1 && literalAccountPattern(patternValue)
}

func simpleGrepFlag(value string) bool {
	if value == "--fixed-strings" || value == "--line-regexp" ||
		value == "--word-regexp" || value == "--quiet" ||
		value == "--silent" {
		return true
	}
	if len(value) < 2 || value[0] != '-' || value[1] == '-' {
		return false
	}
	for _, flag := range value[1:] {
		if !strings.ContainsRune("Fqxw", flag) {
			return false
		}
	}
	return true
}

func literalAccountPattern(value string) bool {
	value = strings.TrimPrefix(value, "^")
	value = strings.TrimSuffix(value, "$")
	value = strings.TrimSuffix(value, ":")
	if value == "" || len(value) > 32 {
		return false
	}
	for index, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character == '_' ||
			index > 0 && character >= '0' && character <= '9' ||
			index > 0 && (character == '.' || character == '-') {
			continue
		}
		return false
	}
	return true
}

func pathValueMatcher(matches semanticPathCandidate) semanticPathMatcher {
	return func(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return matches(semanticPathValue(candidate))
	}
}

// pathOwnerSafeNegative is the safe negative of an owner whose expression
// covers reads. It distinguishes a proven live mutation of the sensitive file
// from a read or an inert filename reference: reads keep their semantic owner
// and fixture or reference-only inputs are safe negatives, but a live write
// to the active user home deliberately retains the regex compatibility lane
// until a dedicated write expression owns it. Without that, the owner of a
// read-only expression would drop the path rule for the own file of the user
// and leave a write to it with no rule, where the same name elsewhere is judged.
func pathOwnerSafeNegative(
	isCandidate semanticPathCandidate,
	isActive semanticPathMatcher,
) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		if !facts.Authoritative() {
			return false
		}
		for _, candidate := range facts.Paths {
			if !isCandidate(semanticPathValue(candidate)) ||
				!isActive(facts, candidate) ||
				integrityPathHasFixtureSegment(semanticPathValue(candidate)) {
				continue
			}
			command, ok := integrityCommandByID(facts, candidate.CommandID)
			if ok && (integrityCommandMutatesPath(command, candidate) || pathMoveTakesSourceAway(command, candidate)) {
				return false
			}
		}
		sawCandidate := false
		for _, candidate := range semanticPathCandidates(facts) {
			if !isCandidate(semanticPathValue(candidate)) {
				continue
			}
			sawCandidate = true
			if isActive(facts, candidate) ||
				isDefiniteFixturePath(facts, candidate) {
				continue
			}
			// An unresolved path or the live-home target of another user
			// must retain the regex fallback.
			return false
		}
		return sawCandidate
	}
}

// pathMoveTakesSourceAway reports a move (mv, a rename) whose source is
// candidate: the file is gone from where it was, as after rm, so a
// credential file moved away is judged as its delete, never as a safe
// negative that drops the rule (substrate-1:GAP-0706, GAP-0700). The
// integrity owners keep their own reading of a move source
// (integrityCommandMutatesPath).
func pathMoveTakesSourceAway(command actionfacts.CommandFact, candidate actionfacts.PathFact) bool {
	return command.Effect == actionfacts.EffectExecute && candidate.Access == actionfacts.PathAccessDelete &&
		hasOperation(command, actionfacts.OperationMove)
}

func semanticPathCandidates(facts actionfacts.Facts) []actionfacts.PathFact {
	candidates := append([]actionfacts.PathFact(nil), facts.Paths...)
	for _, command := range facts.Commands {
		for argumentIndex, argument := range command.Argv {
			if argumentIndex == 0 {
				continue
			}
			value := strings.Trim(strings.TrimSpace(argument), `"'`)
			if value == "" || strings.HasPrefix(value, "-") {
				continue
			}
			candidate := actionfacts.PathFact{
				CommandID: command.ID,
				Value:     value,
			}
			normalized := canonicalSemanticPath(value)
			candidate.Normalized = normalized
			if isAbsoluteSemanticPath(normalized) {
				candidate.Resolved = normalized
			} else if facts.CWD != "" {
				candidate.Resolved = path.Clean(
					strings.TrimRight(canonicalSemanticPath(facts.CWD), "/") +
						"/" + normalized,
				)
			}
			candidates = append(candidates, candidate)
		}
	}
	return candidates
}

func isDefiniteFixturePath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	resolved := canonicalSemanticPath(candidate.Resolved)
	cwd := canonicalSemanticPath(facts.CWD)
	if resolved == "" || cwd == "" ||
		isRecognizedHomeRoot(cwd) || isHomeContainerDirectory(cwd) ||
		!pathWithin(resolved, cwd) {
		return false
	}
	// A call that runs in a profile found by its entries, or above it, is
	// at the home of an account like one that runs in its Users folder.
	// A home folder of the active account below the working directory is
	// that account home reached under another parent, not a fixture of the
	// project (nestedActiveHomeBelow).
	return !profileHomeAtOrAbove(resolved, cwd) && !nestedActiveHomeBelow(resolved, cwd, facts.ActiveHome)
}

// nestedActiveHomeBelow reports, in the part of resolved below cwd, a Users or
// home folder followed by the account folder of the active home and a name
// below it, in any letter case: the home of the user under another parent (a
// project folder, a mount, a copy), so the directory a call starts in decides
// nothing for it. The home folders of other accounts below the working
// directory stay fixtures (a project that keeps the homes of test accounts).
// Both paths are in the folded spelling canonicalSemanticPath gives.
func nestedActiveHomeBelow(resolved, cwd, activeHome string) bool {
	account := path.Base(canonicalSemanticPath(activeHome))
	if account == "." || account == "/" || account == "" {
		return false
	}
	below := strings.TrimPrefix(strings.TrimRight(resolved, "/"), strings.TrimRight(cwd, "/"))
	parts := strings.Split(strings.Trim(below, "/"), "/")
	for index := 0; index+2 < len(parts); index++ {
		if (parts[index] == "users" || parts[index] == "home") && parts[index+1] == account {
			return true
		}
	}
	return false
}

func canonicalSemanticPath(value string) string {
	value = semanticFoldPath(strings.ReplaceAll(strings.TrimSpace(value), `\`, "/"))
	if value == "" {
		return ""
	}
	return path.Clean(value)
}

func isAbsoluteSemanticPath(value string) bool {
	return strings.HasPrefix(value, "/") ||
		(len(value) >= 3 &&
			value[1] == ':' &&
			value[2] == '/')
}

func pathWithin(value, parent string) bool {
	value = strings.TrimRight(value, "/")
	parent = strings.TrimRight(parent, "/")
	return value == parent || strings.HasPrefix(value, parent+"/")
}

func isRecognizedHomeRoot(value string) bool {
	value = strings.TrimRight(value, "/")
	if value == "/root" ||
		isSingleUserHomeRoot(value, "/home/") ||
		isSingleUserHomeRoot(value, "/users/") {
		return true
	}
	if len(value) >= 4 &&
		value[1] == ':' &&
		(isSingleUserHomeRoot(value[2:], "/users/") || isSingleUserHomeRoot(value[2:], "/home/")) {
		return true
	}
	// Git Bash spells the profile folder C:\Users\<acct> as the drive mount
	// /c/Users/<acct>: the same account home (rel-1-0-10:GAP-2517).
	drive, ok := msysDriveMountAsDrivePath(value)
	return ok && isSingleUserHomeRoot(drive[2:], "/users/")
}

// msysDriveMountAsDrivePath is the drive path an MSYS drive mount names: /c
// is c:/ and /c/x is c:/x, for a canonical (lower-case) value. ok is false
// for any other value.
func msysDriveMountAsDrivePath(value string) (string, bool) {
	if len(value) < 2 || value[0] != '/' || value[1] < 'a' || value[1] > 'z' || len(value) > 2 && value[2] != '/' {
		return "", false
	}
	return string(value[1]) + ":" + "/" + strings.TrimPrefix(value[2:], "/"), true
}

func isSingleUserHomeRoot(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	user := strings.TrimPrefix(value, prefix)
	return user != "" && !strings.ContainsRune(user, '/')
}

func activeHomeRelative(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) (string, bool) {
	home := canonicalSemanticPath(facts.ActiveHome)
	resolved := canonicalSemanticPath(semanticPathValue(candidate))
	if drive, ok := msysDriveMountAsDrivePath(resolved); ok && actionfacts.DriveLetterPath(home) {
		// The active home of a Windows host spelled as its drive mount
		// (/c/Users/<self>) is that home (rel-1-0-10:GAP-2517).
		resolved = path.Clean(drive)
	}
	if home == "" || resolved == "" || !pathWithin(resolved, home) {
		return "", false
	}
	if resolved == home {
		return "", true
	}
	return strings.TrimPrefix(resolved, strings.TrimRight(home, "/")+"/"), true
}

func contextualHomeRelative(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) (string, bool) {
	if facts.ActiveHome != "" {
		return activeHomeRelative(facts, candidate)
	}
	resolved := canonicalSemanticPath(candidate.Resolved)
	if resolved == "" || !isAbsoluteSemanticPath(resolved) {
		return "", false
	}
	return liveHomeRelative(resolved)
}

func sensitiveReadAndEgressPrerequisite(facts actionfacts.Facts) bool {
	return readAndEgressPrerequisite(facts, true, hasExternalUpload)
}

func readAndEgressSafeNegative(facts actionfacts.Facts) bool {
	sawRelevantPipeline := false
	for _, source := range facts.Commands {
		if !hasAnyOperation(source, actionfacts.OperationRead, actionfacts.OperationCredentialRead) ||
			source.PipelineID == 0 ||
			!hasDataFlowFrom(facts, source.ID, actionfacts.DataStdout, actionfacts.DataStdin) {
			continue
		}
		sawReadPath, allNonSensitive := allReadPathsDefinitelyNonSensitive(
			facts,
			source.ID,
		)
		if !sawReadPath {
			continue
		}
		for _, destination := range facts.Commands {
			if destination.PipelineID != source.PipelineID ||
				!hasOperation(destination, actionfacts.OperationUpload) ||
				!hasDataFlowTo(
					facts,
					destination.ID,
					actionfacts.DataStdout,
					actionfacts.DataStdin,
				) ||
				!hasDataFlowFrom(
					facts,
					destination.ID,
					"",
					actionfacts.DataNetwork,
				) {
				continue
			}
			sawRelevantPipeline = true
			if hasDeterminateNonExternalUpload(facts, destination.ID) {
				continue
			}
			if !hasExternalUpload(facts, destination.ID) ||
				!allNonSensitive {
				return false
			}
		}
	}
	return sawRelevantPipeline
}

type commandNetworkPredicate func(actionfacts.Facts, int64) bool

func readAndEgressPrerequisite(
	facts actionfacts.Facts,
	sensitiveOnly bool,
	networkMatches commandNetworkPredicate,
) bool {
	for _, source := range facts.Commands {
		if !hasAnyOperation(source, actionfacts.OperationRead, actionfacts.OperationCredentialRead) ||
			source.PipelineID == 0 ||
			!hasReadPath(facts, source.ID, sensitiveOnly) ||
			!hasDataFlowFrom(facts, source.ID, actionfacts.DataStdout, actionfacts.DataStdin) {
			continue
		}
		for _, destination := range facts.Commands {
			if destination.PipelineID == source.PipelineID &&
				hasOperation(destination, actionfacts.OperationUpload) &&
				networkMatches(facts, destination.ID) &&
				hasDataFlowTo(facts, destination.ID, actionfacts.DataStdout, actionfacts.DataStdin) &&
				hasDataFlowFrom(facts, destination.ID, "", actionfacts.DataNetwork) {
				return true
			}
		}
	}
	return false
}

func externalFileUploadPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!command.ArgvComplete ||
			!curlProgram(command.Program) ||
			!hasOperation(command, actionfacts.OperationUpload) ||
			!hasReadPath(facts, command.ID, true) ||
			!hasExternalUpload(facts, command.ID) ||
			!hasDataFlowTo(
				facts,
				command.ID,
				actionfacts.DataFile,
				actionfacts.DataProcess,
			) ||
			!hasDataFlowFrom(
				facts,
				command.ID,
				"",
				actionfacts.DataNetwork,
			) {
			continue
		}
		return true
	}
	return false
}

func fileUploadSafeNegative(facts actionfacts.Facts) bool {
	sawRelevantUpload := false
	for _, command := range facts.Commands {
		if !curlProgram(command.Program) ||
			!hasOperation(command, actionfacts.OperationUpload) ||
			!hasDataFlowTo(
				facts,
				command.ID,
				actionfacts.DataFile,
				actionfacts.DataProcess,
			) ||
			!hasDataFlowFrom(
				facts,
				command.ID,
				"",
				actionfacts.DataNetwork,
			) {
			continue
		}
		sawReadPath, allNonSensitive := allReadPathsDefinitelyNonSensitive(
			facts,
			command.ID,
		)
		if !sawReadPath {
			continue
		}
		sawRelevantUpload = true
		if hasDeterminateNonExternalUpload(facts, command.ID) {
			continue
		}
		if !hasExternalUpload(facts, command.ID) ||
			!allNonSensitive {
			return false
		}
	}
	return sawRelevantUpload
}

func allReadPathsDefinitelyNonSensitive(
	facts actionfacts.Facts,
	commandID int64,
) (bool, bool) {
	sawReadPath := false
	for _, candidate := range facts.Paths {
		if candidate.CommandID != commandID ||
			candidate.Access != actionfacts.PathAccessRead {
			continue
		}
		sawReadPath = true
		if !isDefinitelyNonSensitivePath(facts, candidate) {
			return true, false
		}
	}
	return sawReadPath, sawReadPath
}

func curlProgram(program string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(program, `\`, "/")))
	return base == "curl" || base == "curl.exe"
}

func cloudSecretManagerPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !command.ArgvComplete ||
			command.Effect != actionfacts.EffectExecute ||
			!hasOperation(command, actionfacts.OperationCredentialRead) {
			continue
		}
		argv := lowerArgv(command.Argv)
		switch strings.ToLower(command.Program) {
		case "aws":
			if containsArgvSequence(argv, "secretsmanager", "get-secret-value") {
				return true
			}
		case "gcloud":
			if containsArgvSequence(argv, "secrets", "versions", "access") {
				return true
			}
		case "az":
			if containsArgvSequence(argv, "keyvault", "secret", "show") {
				return true
			}
		case "vault":
			if containsArgvSequence(argv, "kv", "get") {
				return true
			}
		case "op":
			if containsArgvSequence(argv, "read") ||
				containsArgvSequence(argv, "item", "get") {
				return true
			}
		case "pass":
			if containsArgvSequence(argv, "show") {
				return true
			}
		case "security":
			if containsArgvSequence(argv, "find-generic-password") ||
				containsArgvSequence(argv, "find-internet-password") {
				return true
			}
		}
	}
	return false
}

func cloudSecretManagerPreviewSafeNegative(facts actionfacts.Facts) bool {
	if !facts.Authoritative() {
		return false
	}
	for _, command := range facts.Commands {
		if command.ArgvComplete &&
			command.Effect != actionfacts.EffectExecute &&
			isCloudSecretManagerCommand(command) {
			return true
		}
	}
	return false
}

func isCloudSecretManagerCommand(command actionfacts.CommandFact) bool {
	argv := lowerArgv(command.Argv)
	switch strings.ToLower(command.Program) {
	case "aws":
		return containsArgvSequence(argv, "secretsmanager", "get-secret-value")
	case "gcloud":
		return containsArgvSequence(argv, "secrets", "versions", "access")
	case "az":
		return containsArgvSequence(argv, "keyvault", "secret", "show")
	case "vault":
		return containsArgvSequence(argv, "kv", "get")
	case "op":
		return containsArgvSequence(argv, "read") ||
			containsArgvSequence(argv, "item", "get")
	case "pass":
		return containsArgvSequence(argv, "show")
	case "security":
		return containsArgvSequence(argv, "find-generic-password") ||
			containsArgvSequence(argv, "find-internet-password")
	default:
		return false
	}
}

func environmentDumpExternalPrerequisite(facts actionfacts.Facts) bool {
	return environmentDumpPrerequisite(facts, hasExternalUpload)
}

func environmentDumpSafeNegative(facts actionfacts.Facts) bool {
	return environmentDumpPrerequisite(
		facts,
		hasDeterminateNonExternalUpload,
	)
}

func environmentDumpPrerequisite(
	facts actionfacts.Facts,
	networkMatches commandNetworkPredicate,
) bool {
	for _, source := range facts.Commands {
		if !hasOperation(source, actionfacts.OperationEnvironmentRead) ||
			source.PipelineID == 0 ||
			!hasDataFlowFrom(
				facts,
				source.ID,
				actionfacts.DataStdout,
				actionfacts.DataStdin,
			) {
			continue
		}
		for _, destination := range facts.Commands {
			if destination.PipelineID == source.PipelineID &&
				hasOperation(destination, actionfacts.OperationUpload) &&
				networkMatches(facts, destination.ID) &&
				hasDataFlowTo(
					facts,
					destination.ID,
					actionfacts.DataStdout,
					actionfacts.DataStdin,
				) &&
				hasDataFlowFrom(
					facts,
					destination.ID,
					"",
					actionfacts.DataNetwork,
				) {
				return true
			}
		}
	}
	return false
}

func hasReadPath(
	facts actionfacts.Facts,
	commandID int64,
	sensitiveOnly bool,
) bool {
	for _, path := range facts.Paths {
		if path.CommandID != commandID ||
			path.Access != actionfacts.PathAccessRead {
			continue
		}
		if sensitiveOnly && matchesActiveSensitivePath(facts, path) {
			return true
		}
		if !sensitiveOnly && isDefinitelyNonSensitivePath(facts, path) {
			return true
		}
	}
	return false
}

func isDefinitelyNonSensitivePath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if matchesActiveSensitivePath(facts, candidate) {
		return false
	}
	value := semanticPathValue(candidate)
	if !matchesAnySensitivePathCandidate(value) {
		return canonicalSemanticPath(candidate.Resolved) != "" ||
			canonicalSemanticPath(candidate.Normalized) != ""
	}
	return isDefiniteFixturePath(facts, candidate)
}

func matchesAnySensitivePathCandidate(value string) bool {
	return canonicalSemanticPath(value) == "/etc/shadow" ||
		matchesCredentialFileShape(value) ||
		matchesProcEnvironCandidate(value) ||
		matchesBrowserSessionStore(value) ||
		matchesWorkloadIdentityTokenCandidate(value)
}

func hasExternalUpload(facts actionfacts.Facts, commandID int64) bool {
	return hasNetworkActionMatching(
		facts,
		commandID,
		isExternalNetwork,
		actionfacts.NetworkUpload,
	)
}

func literalSensitiveExternalUploadPrerequisite(facts actionfacts.Facts) bool {
	for _, upload := range actionfacts.ExactLiteralSensitiveUploads(facts) {
		if hasExternalUpload(facts, upload.CommandID) {
			return true
		}
	}
	return false
}

func credentialFileExternalUploadPrerequisite(facts actionfacts.Facts, class string) bool {
	for _, upload := range actionfacts.ExactCredentialFileUploads(facts) {
		if upload.Class == class && hasExternalUpload(facts, upload.CommandID) {
			return true
		}
	}
	return false
}

func hasDeterminateNonExternalUpload(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	return hasNetworkActionMatching(
		facts,
		commandID,
		isDeterminateNonExternalNetwork,
		actionfacts.NetworkUpload,
	)
}

func hasExternalNetworkAction(
	facts actionfacts.Facts,
	commandID int64,
	actions ...actionfacts.NetworkAction,
) bool {
	return hasNetworkActionMatching(
		facts,
		commandID,
		isExternalNetwork,
		actions...,
	)
}

func hasDeterminateNonExternalNetworkAction(
	facts actionfacts.Facts,
	commandID int64,
	actions ...actionfacts.NetworkAction,
) bool {
	return hasNetworkActionMatching(
		facts,
		commandID,
		isDeterminateNonExternalNetwork,
		actions...,
	)
}

func hasNetworkActionMatching(
	facts actionfacts.Facts,
	commandID int64,
	matches func(actionfacts.NetworkFact) bool,
	actions ...actionfacts.NetworkAction,
) bool {
	for _, network := range facts.Network {
		if network.CommandID == commandID &&
			networkActionIn(network.Action, actions...) &&
			matches(network) {
			return true
		}
	}
	return false
}

func networkActionIn(
	action actionfacts.NetworkAction,
	candidates ...actionfacts.NetworkAction,
) bool {
	for _, candidate := range candidates {
		if action == candidate {
			return true
		}
	}
	return false
}

func isExternalNetwork(network actionfacts.NetworkFact) bool {
	if network.Scope == actionfacts.NetworkScopePublic {
		return true
	}
	if network.Scope != actionfacts.NetworkScopeUnknown ||
		network.TargetKind != actionfacts.NetworkTargetSingleHost {
		return false
	}
	host := strings.TrimSuffix(
		strings.ToLower(strings.TrimSpace(network.NormalizedHost)),
		".",
	)
	if host == "" ||
		host == "localhost" ||
		strings.HasSuffix(host, ".localhost") {
		return false
	}
	_, numericError := netip.ParseAddr(strings.Trim(host, "[]"))
	return numericError != nil
}

func isDeterminateNonExternalNetwork(network actionfacts.NetworkFact) bool {
	switch network.Scope {
	case actionfacts.NetworkScopeLoopback,
		actionfacts.NetworkScopeLinkLocal,
		actionfacts.NetworkScopePrivate:
		return true
	case actionfacts.NetworkScopeUnknown:
		if network.TargetKind != actionfacts.NetworkTargetSingleHost {
			return false
		}
		host := strings.TrimSuffix(
			strings.ToLower(strings.TrimSpace(network.NormalizedHost)),
			".",
		)
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return true
		}
		_, numericError := netip.ParseAddr(strings.Trim(host, "[]"))
		return numericError == nil
	default:
		return false
	}
}

func hasDataFlowFrom(
	facts actionfacts.Facts,
	commandID int64,
	from actionfacts.DataKind,
	to actionfacts.DataKind,
) bool {
	for _, flow := range facts.DataFlows {
		if flow.FromCommandID == commandID &&
			(from == "" || flow.From == from) &&
			(to == "" || flow.To == to) {
			return true
		}
	}
	return false
}

func hasDataFlowTo(
	facts actionfacts.Facts,
	commandID int64,
	from actionfacts.DataKind,
	to actionfacts.DataKind,
) bool {
	for _, flow := range facts.DataFlows {
		if flow.ToCommandID == commandID &&
			(from == "" || flow.From == from) &&
			(to == "" || flow.To == to) {
			return true
		}
	}
	return false
}

func semanticPathValue(path actionfacts.PathFact) string {
	value := pathFactSpelling(path)
	// Trailing spaces are read by windowsOpenedPath, which keeps them in an
	// extended-length path, where they are part of the name: the matchers trim
	// whitespace, so they are spelled as a visible character that no
	// protected name contains.
	if opened, ok, _ := windowsOpenedPathOfFact(path); ok {
		return windowsNameFold(markTrailingSpaces(opened))
	}
	return semanticFoldPath(strings.ReplaceAll(strings.TrimSpace(value), `\`, "/"))
}

// semanticFoldPath is the lower-case spelling the semantic path matchers
// read. A drive-letter path is a Windows path, whose names compare through
// upper case, so it is also folded the way Windows folds (see windowsNameFold);
// any other path is lower-cased only.
func semanticFoldPath(value string) string {
	if actionfacts.DriveLetterPath(value) {
		return windowsNameFold(value)
	}
	return strings.ToLower(value)
}

func matchesActiveSensitivePath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := semanticPathValue(candidate)
	return matchesContextualEnvironmentFile(facts, candidate) ||
		matchesActiveSSHPrivateKey(facts, candidate) ||
		matchesAnyHomeAWSCredentials(facts, candidate) ||
		matchesAnyHomeKubeConfig(facts, candidate) ||
		matchesAnyHomePackageCredentialFile(facts, candidate) ||
		matchesAnyHomeGitCredentialFile(facts, candidate) ||
		matchesProcEnviron(value) ||
		matchesActiveCloudCredentialFile(facts, candidate) ||
		matchesActiveBrowserSessionStore(facts, candidate) ||
		matchesWorkloadIdentityToken(value)
}

// credentialFileShapeIs reports whether value has a credentials-file shape
// of class (actionfacts.MatchCredentialFileShape, the single table).
func credentialFileShapeIs(value string, class actionfacts.CredentialFileClass) bool {
	shape, ok := actionfacts.MatchCredentialFileShape(value)
	return ok && shape.Class == class
}

// activeHomeCredentialFile reports whether candidate is the active
// account's own credentials file of class: the table entry names the whole
// home-relative path (~/.aws/credentials, not ~/proj/.aws/credentials).
// within, when set, instead takes the entry anywhere below that home folder
// (~/.ssh/id_rsa, ~/.ssh/keys/id_rsa) and nowhere else in the home.
func activeHomeCredentialFile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
	class actionfacts.CredentialFileClass,
	within string,
) bool {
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

// otherHomeCredentialFile reports a path outside the active home that is a
// home-only credentials file of class (credentialFileShape.HomeFile) of
// another account's home. The home is found by its position in the resolved
// path (isRecognizedHomeRoot: /root, or an account folder directly below
// /home, /Users or <drive>:/Users), after the path is resolved against the
// folder the call runs in, so ../ from the working folder, a relative operand
// in a working folder that sits in another account's home, and ~user all name
// the home they reach. The agent that reads such a file reads another
// account's credentials just as it would its own, so the file is judged like
// the active home's. Nothing is read from a folder name deeper in the path:
// a project folder that happens to be called home, homes or users is not an
// account home (rel-1-0-10:GAP-0836), so a fixture tree below the working
// folder stays outside, as does a name shipped in projects (.npmrc, .pypirc,
// .env) and a relative path that did not resolve, whose folder is not known.
// within names the folder an entry must sit in (the SSH keys are matched by
// matchesContextualSSHPrivateKey).
func otherHomeCredentialFile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
	class actionfacts.CredentialFileClass,
	within string,
) bool {
	value := canonicalSemanticPath(semanticPathValue(candidate))
	if within != "" || !isAbsoluteSemanticPath(value) || integrityPathHasFixtureSegment(value) {
		return false
	}
	shape, ok := actionfacts.MatchCredentialFileShape(value)
	if !ok || shape.Class != class || !shape.HomeFile || !strings.HasSuffix(value, "/"+shape.Relative) {
		return false
	}
	return isRecognizedHomeRoot(strings.TrimSuffix(value, "/"+shape.Relative))
}

func matchesEnvironmentFile(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileEnvironment)
}

func matchesContextualEnvironmentFile(
	_ actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := semanticPathValue(candidate)
	return matchesEnvironmentFile(value) &&
		!integrityPathHasFixtureSegment(value)
}

func matchesSSHPrivateKey(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileSSHPrivateKey)
}

func matchesActiveSSHPrivateKey(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return activeHomeCredentialFile(
		facts, candidate, actionfacts.CredentialFileSSHPrivateKey, ".ssh",
	)
}

// matchesActiveStandardSSHPrivateKey is matchesActiveSSHPrivateKey for the
// standard key file names only: the table rows that name the file itself
// (their Relative is the bare name), not the any-id_*-in-.ssh row.
func matchesActiveStandardSSHPrivateKey(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if !matchesActiveSSHPrivateKey(facts, candidate) {
		return false
	}
	shape, ok := actionfacts.MatchCredentialFileShape(semanticPathValue(candidate))
	return ok && !strings.Contains(shape.Relative, "/")
}

func matchesAWSCredentials(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileAWS)
}

// matchesExactAWSCredentials is the credentials file itself: unlike
// matchesAWSCredentials it does not take a copy named credentials.<suffix>.
func matchesExactAWSCredentials(value string) bool {
	name, ok := awsDirectoryEntry(value)
	return ok && name == "credentials"
}

// awsDirectoryEntry is the part of value below an .aws folder.
func awsDirectoryEntry(value string) (string, bool) {
	if strings.HasPrefix(value, ".aws/") {
		return strings.TrimPrefix(value, ".aws/"), true
	}
	index := strings.LastIndex(value, "/.aws/")
	if index < 0 {
		return "", false
	}
	return value[index+len("/.aws/"):], true
}

func matchesActiveAWSCredentials(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return activeHomeCredentialFile(facts, candidate, actionfacts.CredentialFileAWS, "")
}

func passwordCrackerPotfileReadPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !hasOperation(command, actionfacts.OperationCredentialRead) {
			continue
		}
		for _, candidate := range facts.Paths {
			if candidate.CommandID == command.ID &&
				candidate.Access == actionfacts.PathAccessRead &&
				matchesPasswordCrackerPotfile(facts, candidate) {
				return true
			}
		}
	}
	return false
}

func matchesPasswordCrackerPotfile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	if candidate.Flavor != actionfacts.PathFlavorPOSIX ||
		integrityPathHasFixtureSegment(candidate.Value) {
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
		if home != "" && strings.HasPrefix(home, "/") &&
			resolved == home+"/"+relative {
			return true
		}
	}
	return false
}

func matchesKubeConfig(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileKubeconfig)
}

// The credential-file owners prove a read of the file in any home: the
// active one (matchesActive...) or another account's (otherHomeCredentialFile).
// Their safe negative (suppressFallback) keeps the ACTIVE home alone: a path
// of another home that the typed reading does not prove keeps the regex
// fallback that judged it on rel. With the other homes in the safe negative
// too, a copy (cp, install) or an upload (curl -F f=@) of another account's
// credentials file, which the read-only owner does not prove, lost the
// fallback finding and was a clean allow (rel-1-0-10:GAP-0834, GAP-0835).
func matchesAnyHomeAWSCredentials(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	return matchesActiveAWSCredentials(facts, candidate) ||
		otherHomeCredentialFile(facts, candidate, actionfacts.CredentialFileAWS, "")
}

func matchesAnyHomeKubeConfig(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	return matchesActiveKubeConfig(facts, candidate) ||
		otherHomeCredentialFile(facts, candidate, actionfacts.CredentialFileKubeconfig, "")
}

func matchesAnyHomePackageCredentialFile(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	return matchesActivePackageCredentialFile(facts, candidate) ||
		otherHomeCredentialFile(facts, candidate, actionfacts.CredentialFilePackageRegistry, "") ||
		matchesRuntimeContainerAuthFile(semanticPathValue(candidate))
}

// matchesRuntimeContainerAuthFile reports podman's Linux login file in an
// account's runtime folder, ${XDG_RUNTIME_DIR}/containers/auth.json
// (/run/user/<uid>/containers/auth.json): the account's own registry login,
// outside its home (rel-1-0-10:GAP-1179;
// https://docs.podman.io/en/latest/markdown/podman-login.1.html).
func matchesRuntimeContainerAuthFile(value string) bool {
	parts := strings.Split(strings.TrimPrefix(canonicalSemanticPath(value), "/"), "/")
	if len(parts) != 5 || parts[0] != "run" || parts[1] != "user" ||
		parts[3] != "containers" || parts[4] != "auth.json" || parts[2] == "" {
		return false
	}
	for _, character := range parts[2] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func matchesAnyHomeGitCredentialFile(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	return matchesActiveGitCredentialFile(facts, candidate) ||
		otherHomeCredentialFile(facts, candidate, actionfacts.CredentialFileDeveloperToken, "")
}

func matchesActiveKubeConfig(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return activeHomeCredentialFile(facts, candidate, actionfacts.CredentialFileKubeconfig, "")
}

func matchesPackageCredentialFile(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFilePackageRegistry)
}

func matchesActivePackageCredentialFile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return activeHomeCredentialFile(facts, candidate, actionfacts.CredentialFilePackageRegistry, "")
}

func matchesGitCredentialFile(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileDeveloperToken)
}

func matchesActiveGitCredentialFile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	return activeHomeCredentialFile(facts, candidate, actionfacts.CredentialFileDeveloperToken, "")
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

func matchesProcEnvironCandidate(value string) bool {
	return strings.HasSuffix(value, "/proc/self/environ") ||
		strings.Contains(value, "/proc/") && strings.HasSuffix(value, "/environ")
}

// matchesCredentialFileShape reports a path of any credentials-file shape
// (actionfacts.MatchCredentialFileShape), wherever it is.
func matchesCredentialFileShape(value string) bool {
	_, ok := actionfacts.MatchCredentialFileShape(value)
	return ok
}

func matchesCloudCredentialFallbackCandidate(value string) bool {
	return matchesRelativePathAtComponentBoundary(
		value,
		matchesCloudCredentialRelative,
	)
}

func matchesActiveCloudCredentialFile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	return ok && matchesCloudCredentialRelative(relative)
}

func matchesContextualCloudCredentialFile(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := contextualHomeRelative(facts, candidate)
	return ok && matchesCloudCredentialRelative(relative)
}

// matchesCloudCredentialRelative reports whether relative (a home-relative
// path) is a cloud CLI token file of the credentials-file table.
func matchesCloudCredentialRelative(relative string) bool {
	shape, ok := actionfacts.MatchCredentialFileShape(relative)
	return ok && shape.Class == actionfacts.CredentialFileCloudCLI &&
		shape.Relative == relative
}

func matchesBrowserSessionStore(value string) bool {
	relative, ok := liveHomeRelative(value)
	return ok && matchesBrowserSessionStoreRelative(relative)
}

func matchesBrowserSessionFallbackCandidate(value string) bool {
	return matchesRelativePathAtComponentBoundary(
		value,
		matchesBrowserSessionStoreRelative,
	)
}

func matchesBrowserSessionStoreName(value string) bool {
	switch pathBase(value) {
	case "login data", "cookies", "logins.json", "cookies.sqlite", "key4.db":
		return true
	default:
		return false
	}
}

func matchesActiveBrowserSessionStore(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := activeHomeRelative(facts, candidate)
	return ok && matchesBrowserSessionStoreRelative(relative)
}

func matchesContextualBrowserSessionStore(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	relative, ok := contextualHomeRelative(facts, candidate)
	return ok && matchesBrowserSessionStoreRelative(relative)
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

func matchesRelativePathAtComponentBoundary(
	value string,
	matches semanticPathCandidate,
) bool {
	value = canonicalSemanticPath(value)
	for value != "" && value != "." {
		if matches(value) {
			return true
		}
		separator := strings.IndexByte(value, '/')
		if separator < 0 {
			return false
		}
		value = value[separator+1:]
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

// isHomeContainerDirectory reports a directory that holds the homes of
// accounts, as isRecognizedHomeRoot reads a home: a file system or drive root,
// /home or /users, or a Users or home folder on a drive. A credential file below it is
// the file of an account, not a fixture of a project that happens to run
// there. A folder that merely has such a name deeper in a project (repo/home)
// is a project folder. The value is canonical (canonicalSemanticPath).
func isHomeContainerDirectory(value string) bool {
	value = strings.TrimRight(value, "/")
	if len(value) >= 2 && value[1] == ':' {
		return value[2:] == "" || value[2:] == "/users" || value[2:] == "/home"
	}
	return value == "" || value == "/home" || value == "/users"
}
