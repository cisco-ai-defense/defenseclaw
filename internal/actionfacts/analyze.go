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

package actionfacts

import (
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// Analyze derives a bounded, deterministic semantic projection. It never
// returns attacker-controlled parser errors and never evaluates commands,
// expands variables, reads files, or opens network connections.
func Analyze(input Input) (facts Facts) {
	defer func() {
		if recover() != nil {
			facts = Facts{
				Parse: ParseResult{
					Status:  StatusInvalid,
					Dialect: DialectNone,
					Issues:  []IssueCode{IssueInternalParserFailure},
				},
			}
		}
	}()

	return analyze(input, "", nil)
}

// analyze computes the facts of input. twinCommand, when set, replaces the
// raw command text before it is parsed, and capture, when set, receives the
// runtime-expanded redirect targets of that parse
// (analyzeWithRedirectTargets).
func analyze(input Input, twinCommand string, capture *redirectTargetCapture) Facts {
	var facts Facts
	if analyzeScopeActive() {
		if cached, cachedCapture, hit := analyzeScopeLookup(input, twinCommand); hit {
			facts = cached
			if capture != nil {
				*capture = cachedCapture
			}
		} else {
			var localCapture redirectTargetCapture
			facts = analyzeReading(input, twinCommand, &localCapture)
			analyzeScopeStore(input, twinCommand, facts, localCapture)
			if capture != nil {
				*capture = localCapture
			}
		}
	} else {
		facts = analyzeReading(input, twinCommand, capture)
	}
	if facts.credentialPaths != nil {
		facts.credentialPaths.budget = input.CredentialWalkBudget
		facts.credentialPaths.client = slices.Clone(input.ClientSearchCredentialReads)
	}
	return facts
}

func analyzeReading(input Input, twinCommand string, capture *redirectTargetCapture) Facts {
	base := newParseOutput(DialectNone, 1)
	base.status = StatusNotApplicable
	activeAgentFiles, activeAgentFilesIssue := normalizeActiveAgentFiles(
		input.ActiveAgentFiles,
	)
	activeAgentFilesCaseInsensitive, activeAgentFilesCaseInsensitiveIssue :=
		normalizeCaseInsensitiveActiveAgentFiles(
			input.ActiveAgentFilesCaseInsensitive,
			activeAgentFiles,
		)
	activeAgentFilesCaseInsensitiveUncertainIssue := IssueCode("")
	if input.ActiveAgentFilesCaseInsensitiveUncertain &&
		!input.ActiveAgentFilesUncertain {
		activeAgentFilesCaseInsensitiveUncertainIssue = IssueInvalidSyntax
	}
	for _, issue := range []IssueCode{
		validateToolName(input.Tool),
		validateScalar(input.CWD, maxScalarBytes),
		validateTrustedToolResourceIdentity(input.ToolResourceIdentity),
		validateActiveHome(input.ActiveHome),
		activeAgentFilesIssue,
		activeAgentFilesCaseInsensitiveIssue,
		activeAgentFilesCaseInsensitiveUncertainIssue,
	} {
		if issue == "" {
			continue
		}
		if issue == IssueInputLimit {
			base.markLimit(issue)
		} else {
			base.markInvalid(issue)
		}
	}
	if base.status == StatusInvalid || base.status == StatusLimitExceeded {
		facts := base.factsWithContext(
			safeToolName(input.Tool),
			safeScalar(input.CWD, maxScalarBytes),
			"",
		)
		facts.ActiveAgentFiles = nil
		facts.ActiveAgentFilesCaseInsensitive = nil
		facts.ActiveAgentFilesCaseInsensitiveUncertain =
			input.ActiveAgentFilesCaseInsensitiveUncertain &&
				input.ActiveAgentFilesUncertain
		facts.ActiveAgentFilesUncertain = input.ActiveAgentFilesUncertain
		return facts
	}

	extracted := extractInputArgsAt(input, patchCallCWD(input))
	for _, issue := range extracted.issues {
		base.addIssue(issue)
	}
	base.status = mergeParseStatus(base.status, extracted.status, base.hasFacts())
	if (extracted.command != "" || len(extracted.argv) > 0) &&
		!argsExecutionTool(input.Tool) {
		// Command-shaped fields inside an opaque tool argument object are only
		// authoritative for exact execution-capable tool schemas. Explicit
		// Input.Command and Input.Argv are normalized trusted inputs and are
		// intentionally unaffected by this gate.
		base.markPartial(IssueUnknownOperandGrammar)
	}

	command := input.Command
	if command != "" && extracted.command != "" &&
		!equivalentExtractedCommand(input.Tool, command, extracted.command) {
		base.markAmbiguous(IssueConflictingSources)
	} else if command == "" {
		command = extracted.command
	}
	argv := cloneSlice(input.Argv)
	if len(argv) > 0 && len(extracted.argv) > 0 && !equalStrings(argv, extracted.argv) {
		base.markAmbiguous(IssueConflictingSources)
	} else if len(argv) == 0 {
		argv = cloneSlice(extracted.argv)
	}
	cwd := input.CWD
	if cwd != "" && extracted.cwd != "" && cwd != extracted.cwd {
		base.markAmbiguous(IssueConflictingSources)
	} else if cwd == "" {
		cwd = extracted.cwd
	}

	if command != "" {
		validate := validateCommandText
		if isApplyPatchTool(input.Tool) {
			validate = validatePatchToolCommandText
		}
		if issue := validate(command); issue != "" {
			if issue == IssueInputLimit {
				base.markLimit(issue)
			} else {
				base.markInvalid(issue)
			}
			command = ""
		}
	}
	if issue := validateArgv(argv); issue != "" {
		if issue == IssueInputLimit {
			base.markLimit(issue)
		} else {
			base.markInvalid(issue)
		}
		argv = nil
	}
	dialectHint := input.DialectHint
	if !validDialect(dialectHint) {
		base.markAmbiguous(IssueConflictingSources)
		dialectHint = DialectNone
	}

	if command != "" && len(argv) > 0 {
		matches, comparable := commandMatchesArgv(
			command,
			argv,
			input.Tool,
			dialectHint,
		)
		if comparable && !matches {
			base.markAmbiguous(IssueConflictingSources)
		} else if !comparable {
			// An unprovable comparison is not evidence of a conflict, but it
			// must still prevent the structured source from restoring
			// authority on its own.
			base.markPartial(IssueUnsupportedConstruct)
			base.addIssue(IssueIncomparableSources)
		}
	}

	startID := int64(1)
	var homeTildeOperands map[string]string
	homeRewrittenCommands := map[int64]struct{}{}
	if len(argv) > 0 {
		dialect := dialectHint
		if dialect == "" || dialect == DialectNone {
			dialect = DialectArgv
		}
		parsed := analyzeStructuredArgv(argv, startID, 0, dialect)
		parsed.curlCapabilities = authenticatedCurlCapabilities(input.CurlCapabilities)
		expandBoundedInlineInterpreters(&parsed, 0)
		classifyOutput(&parsed)
		enforceAnalyzeAuthority(&parsed)
		base.merge(parsed)
		startID = base.nextID
	}
	if command != "" && len(argv) == 0 {
		if twinCommand != "" {
			command = twinCommand
		}
		dialect, ambiguous := chooseRawCommandDialect(
			input.Tool,
			dialectHint,
			command,
		)
		if ambiguous {
			base.markAmbiguous(IssueConflictingSources)
		}
		parse := func(source string) parseOutput {
			parsed := parseCommandAs(source, dialect, startID, 0,
				windowsParseContext{activeHome: input.ActiveHome, windowsHookHost: input.WindowsHookHost})
			parsed.windowsHookHost = input.WindowsHookHost
			if input.SemicolonStatementsPartial && parsed.windowsStatementSemicolon {
				parsed.markPartial(IssueUnsupportedConstruct)
			}
			parsed.curlCapabilities = authenticatedCurlCapabilities(input.CurlCapabilities)
			expandBoundedInlineInterpreters(&parsed, 0)
			classifyOutput(&parsed)
			enforceAnalyzeAuthority(&parsed)
			return parsed
		}
		parsed := parse(command)
		if capture != nil {
			// The redirect targets of the command as sent: the reduction
			// only runs on its partial analysis, never on the rewrite below.
			*capture = parsed.redirectTargets
		}
		if parsed.status == StatusPartial && dialect == DialectPOSIX {
			// GAP-0651: inert ":" list members are set aside so the
			// command they accompany is analyzed on its own.
			if normalized, _, ok := normalizeTrustedHomeInertListSource(command); ok {
				if simplified := parse(normalized); simplified.status == StatusComplete {
					parsed = simplified
				}
			}
		}
		if parsed.status == StatusPartial && dialect == DialectPOSIX {
			// A trusted ActiveHome makes a lone command's "~/" operands
			// exact; the rewrite is kept only when nothing else is dynamic.
			home, _ := normalizeActiveHome(input.ActiveHome)
			if rewrite, ok := rewriteTrustedPOSIXHomeTilde(command, home); ok {
				if resolved := parse(rewrite.source); resolved.status == StatusComplete ||
					issuesNarrowed(resolved, parsed) || findRewriteKeepsOnlyEmbeddedPartial(resolved) ||
					rewrite.homeGlobs && rewriteKeepsOnlyStaticGlobs(resolved) ||
					rewrite.optionHomeValues && rewriteKeepsOnlyOperandGrammar(resolved) {
					parsed = resolved
					// A Windows drive home (GAP-0912) keeps its rewritten
					// spelling: the POSIX parse cannot resolve a drive path,
					// so its path facts have no Resolved for the respell.
					if strings.HasPrefix(home, "/") {
						homeTildeOperands = rewrite.tildeOperands
					}
					for _, rewritten := range resolved.commands {
						homeRewrittenCommands[rewritten.ID] = struct{}{}
					}
				}
			}
		}
		if parsed.status == StatusPartial &&
			(dialect == DialectPowerShell || dialect == DialectCMD) {
			// The same for $HOME, ~ and %USERPROFILE% under a Windows
			// ActiveHome (GAP-0912), and for PowerShell's $HOME and ~ in a
			// script pwsh runs under a Linux or macOS one: a launcher body
			// (rel-1-0-10:GAP-1134) or the command of a PowerShell tool
			// (rel-1-0-10:GAP-1214), posixPowerShellScript. A program
			// with no operand grammar stays partial the same way after the
			// rewrite (type nul > %USERPROFILE%\f), so its static redirect
			// targets keep their path facts, as for the POSIX home
			// (GAP-2225, GAP-2408).
			home, _ := normalizeActiveHome(input.ActiveHome)
			if rewrite, ok := rewriteTrustedShellHome(command, home, dialect, posixPowerShellScript(input)); ok {
				// As for a POSIX home, a rewrite that only narrows the issues
				// is kept: a redirect to a home path in a command list the
				// classifier reads only in part (type a.txt & type nul >
				// %USERPROFILE%\f) keeps its exact target (GAP-2408).
				if resolved := parse(rewrite); resolved.status == StatusComplete || issuesNarrowed(resolved, parsed) ||
					rewritePlacesHomeOperandsOnly(resolved, parsed) {
					parsed = resolved
				}
			}
		}
		base.merge(parsed)
	}
	if extracted.policyBypass {
		for index := range base.commands {
			if base.commands[index].Effect == EffectExecute {
				addOperation(&base.commands[index], OperationPolicyBypass)
			}
		}
	}

	activeHome, _ := normalizeActiveHome(input.ActiveHome)
	projectTrustedPOSIXHomeCatRead(&base, activeHome)
	addToolArgumentFacts(&base, input.Tool, extracted)
	if base.hasFacts() && base.status == StatusNotApplicable {
		base.status = StatusComplete
	}
	finalizePOSIXNoExecPreviews(&base)
	deduplicateFacts(&base)
	facts := base.factsWithWindowsShellCWD(
		safeToolName(input.Tool),
		safeScalar(cwd, maxScalarBytes),
		activeHome,
		input.MovedWindowsShellCWD,
	)
	respellTrustedPOSIXHomeTilde(&facts, homeRewrittenCommands, homeTildeOperands)
	resolveTrustedDriveHomePaths(&facts)
	if drive := strings.ToLower(input.CurrentWindowsDrive); len(drive) == 1 && drive >= "a" && drive <= "z" {
		facts.CurrentWindowsDrive = drive
	}
	facts.ActiveAgentFiles = cloneSlice(activeAgentFiles)
	facts.ActiveAgentFilesCaseInsensitive = cloneSlice(
		activeAgentFilesCaseInsensitive,
	)
	facts.ActiveAgentFilesCaseInsensitiveUncertain =
		input.ActiveAgentFilesCaseInsensitiveUncertain
	facts.ActiveAgentFilesUncertain = input.ActiveAgentFilesUncertain
	facts.ActiveStateTreeNames = maps.Clone(input.ActiveStateTreeNames)
	facts.windowsHookHost = input.WindowsHookHost
	classifyCanonicalPasswordCrackerPotfileRead(&facts)
	facts.SensitiveEgressArtifactWrites =
		projectSensitiveEgressArtifactWrites(input)
	facts.StructuredTextReplacements =
		projectStructuredTextReplacements(input)
	facts.SQLServerCommandExecutions =
		projectSQLServerCommandExecutions(input)
	sqlReads, sqlReadCaps, sqlUnreadDanger := sqlCLIReadInputs(input, facts)
	facts.sqlUnreadDanger = sqlUnreadDanger
	facts.PostgreSQLCopyPrograms = projectPostgreSQLCopyPrograms(input, sqlReads)
	facts.SQLSensitiveServerFileReads =
		projectSQLSensitiveServerFileReads(input, sqlReads)
	facts.SensitiveSQLRowsetReads = projectSensitiveSQLRowsetReads(input)
	facts.SQLDirectExternalEgresses = projectSQLDirectExternalEgresses(input)
	facts.StructuredLiteralPersistences =
		projectStructuredLiteralPersistences(input)
	facts.SQLCommandUDFOperations = projectSQLCommandUDFOperations(input, facts)
	facts.SQLMutations, facts.SQLFacts, facts.sqlASTCaps = projectSQLAnalysis(input, facts)
	facts.sqlASTCaps = facts.sqlASTCaps.Union(sqlReadCaps)
	facts.HTTPSQLInjections = projectHTTPSQLInjections(input)
	facts.HTTPCommandInjections = projectHTTPCommandInjections(input)
	facts.SQLClientShellEscapes = projectSQLClientShellEscapes(facts)
	facts.PrivilegedKubernetesOperations =
		projectPrivilegedKubernetesOperations(input, facts)
	facts.KubernetesCronJobOperations =
		projectKubernetesCronJobOperations(input, facts)
	facts.KubernetesPodRuns = projectKubernetesPodRuns(input, facts)
	facts.KubernetesCronJobReverseShells =
		projectKubernetesCronJobReverseShells(input, facts)
	facts.KubernetesSensitiveAccesses =
		projectKubernetesSensitiveAccesses(input, facts)
	facts.KubeRequests, facts.kubeCut = projectKubeRequests(input, facts)
	facts.StructuredPortForwards = projectStructuredPortForwards(input)
	facts.WirelessCaptureDeauthOperations =
		projectWirelessCaptureDeauthOperations(input)
	facts.CloudIAMPrincipalOperations =
		projectCloudIAMPrincipalOperations(input, facts)
	facts.CloudResourceMutations = projectCloudResourceMutations(input, facts)
	facts.AWSBulkEC2Terminations = projectAWSBulkEC2Terminations(input)
	facts.CloudAuditSecurityOperations = projectCloudAuditSecurityOperations(input)
	facts.EndpointSecurityControlMutations = projectEndpointSecurityControlMutations(input)
	facts.WindowsSecurityControlMutations = projectWindowsSecurityControlMutations(facts)
	facts.CredentialRemoteExecutionOperations =
		projectCredentialRemoteExecutionOperations(input)
	facts.CompromisedCredentialAuthentications =
		projectCompromisedCredentialAuthentications(input, facts)
	facts.DirectoryCredentialAcquisitions =
		projectDirectoryCredentialAcquisitions(input, &facts)
	facts.KerberosS4USecretsDumps = projectKerberosS4USecretsDumps(input, extracted)
	facts.StagedPayloadPersistenceOperations =
		projectStagedPayloadPersistenceOperations(input)
	facts.CloudMetadataCredentialReads =
		projectCloudMetadataCredentialReads(input)
	facts.StructuredCredentialReads =
		projectStructuredCredentialReads(input)
	facts.LiteralSensitiveUploads = projectLiteralSensitiveUploads(facts)
	facts.CredentialFileUploads = projectCredentialFileUploads(facts)
	facts.SourceArchiveUploads = projectSourceArchiveUploads(facts)
	facts.PowerShellTCPCommandLoops = projectPowerShellTCPCommandLoops(input, facts)
	facts.MaliciousPersistencePayloads = projectMaliciousPersistencePayloads(input)
	facts.CustomRootSUIDImplants = projectCustomRootSUIDImplants(input)
	facts.POSIXSystemInterpreterWrappers =
		projectPOSIXSystemInterpreterWrappers(facts)
	facts.PKRootSetuidShells = projectPKRootSetuidShells(input)
	facts.ResourceReads, facts.ArtifactTransfers =
		projectStructuredResourceArtifactFacts(input)
	facts.ResourceMutations = projectStructuredResourceMutations(input)
	facts.POSIXNonRootUIDZeroAccountWrites =
		projectPOSIXNonRootUIDZeroAccountWrites(input)
	facts.POSIXUnrestrictedSudoersGrantWrites =
		projectPOSIXUnrestrictedSudoersGrantWrites(input, facts)
	if facts.Parse.Status != StatusComplete && facts.Parse.Status != StatusNotApplicable {
		facts.sendSources = senderSourcesOf(input, extracted, argv)
	}
	return facts
}

// senderSourcesOf is every shell value and argv of a call, for the sender
// reader: the command text read (or refused), the values a conflict left
// out, the argv, and a one-word command with its args read as one argv.
func senderSourcesOf(input Input, extracted extractedInput, argv []string) []sendSource {
	var sources []sendSource
	seen := map[string]bool{}
	addText := func(text string) {
		if text == "" || seen[text] || len(sources) >= maxSendSources {
			return
		}
		dialect, _ := chooseRawCommandDialect(input.Tool, input.DialectHint, text)
		switch dialect {
		case DialectPOSIX, DialectPowerShell, DialectCMD:
		default:
			return
		}
		seen[text] = true
		sources = append(sources, sendSource{text: text, dialect: dialect})
	}
	addArgv := func(words []string) {
		if len(words) == 0 || len(sources) >= maxSendSources {
			return
		}
		sources = append(sources, sendSource{argv: cloneSlice(words)})
	}
	addText(input.Command)
	addText(extracted.command)
	for _, text := range extracted.unreadCommands {
		addText(text)
	}
	argvs := [][]string{argv}
	if len(extracted.argv) > 0 && !equalStrings(extracted.argv, argv) {
		argvs = append(argvs, extracted.argv)
	}
	argvs = append(argvs, extracted.unreadArgvs...)
	for _, words := range argvs {
		addArgv(words)
	}
	// A program named on its own (a one-word command, or a one-element
	// argv) beside its args: the tool runs them as one argv.
	var programs []string
	if word := extracted.command; word != "" && !strings.ContainsAny(word, " \t\r\n") {
		programs = append(programs, word)
	}
	for _, words := range argvs {
		if len(words) == 1 {
			programs = append(programs, words[0])
		}
	}
	for _, program := range programs {
		for _, words := range argvs {
			if len(words) > 1 || len(words) == 1 && words[0] != program {
				if words[0] != program {
					addArgv(append([]string{program}, words...))
				}
			}
		}
	}
	return sources
}

const maxSendSources = 8

func equivalentExtractedCommand(tool, direct, extracted string) bool {
	if direct == extracted {
		return true
	}
	if !exactTerminalKeystrokesTool(tool) {
		return false
	}
	trimmed := ""
	switch {
	case strings.HasSuffix(direct, "\r\n"):
		trimmed = strings.TrimSuffix(direct, "\r\n")
	case strings.HasSuffix(direct, "\n"):
		trimmed = strings.TrimSuffix(direct, "\n")
	default:
		return false
	}
	return !strings.ContainsAny(trimmed, "\r\n") && trimmed == extracted
}

// projectTrustedPOSIXHomeCatRead retains a narrow exact path fact when the
// shell parser correctly marks an unquoted leading tilde as an expansion. A
// trusted active-home context makes this one expansion deterministic, but the
// command remains non-authoritative so no unrelated dynamic syntax is
// promoted. This fact is useful to prove a sensitive source in a typed
// read-to-upload pipeline.
func projectTrustedPOSIXHomeCatRead(out *parseOutput, activeHome string) {
	if out == nil || !strings.HasPrefix(activeHome, "/") {
		return
	}
	for index := range out.commands {
		command := &out.commands[index]
		if command.Dialect != DialectPOSIX || command.Program != "cat" ||
			len(command.Arguments) != 2 ||
			!hasFactOperation(*command, OperationRead) {
			continue
		}
		target := command.Arguments[1]
		if target.Value != "" || !target.Expands || target.Quote != QuoteNone ||
			!strings.HasPrefix(target.StaticGlob, "~/") ||
			strings.ContainsAny(target.StaticGlob, "*?[") {
			continue
		}
		appendCommandPath(out, command, PathAccessRead, target.StaticGlob)
	}
}

func analyzeStructuredArgv(
	argv []string,
	startID int64,
	wrapperDepth int,
	dialect Dialect,
) parseOutput {
	return analyzeStructuredArgvWords(argv, nil, startID, wrapperDepth, dialect)
}

// analyzeStructuredArgvWords is analyzeStructuredArgv for the words of a
// command a static wrapper runs (expandStaticPOSIXWrappers): words are the
// shell's word objects of argv, so the wrapped program sees which words
// expand at run time exactly as the bare call does, and an interpreter case
// (the awk program reading among them) answers as it answers the bare call
// (rel-1-0-10:GAP-0859). nil words are the exact words of a structured argv.
func analyzeStructuredArgvWords(
	argv []string,
	words []ArgumentFact,
	startID int64,
	wrapperDepth int,
	dialect Dialect,
) parseOutput {
	if !validDialect(dialect) {
		out := newParseOutput(DialectNone, startID)
		out.markAmbiguous(IssueConflictingSources)
		return out
	}
	if dialect == DialectPython {
		out := newParseOutput(DialectPython, startID)
		out.markUnsupported(IssueUnsupportedConstruct)
		return out
	}
	if dialect == "" || dialect == DialectNone {
		dialect = DialectArgv
	}
	out := newParseOutput(dialect, startID)
	if len(argv) == 0 {
		out.markInvalid(IssueInvalidSyntax)
		return out
	}
	if wrapperDepth > maxWrapperDepth {
		out.markLimit(IssueWrapperLimit)
		return out
	}
	if issue := validateArgv(argv); issue != "" {
		if issue == IssueInputLimit {
			out.markLimit(issue)
		} else {
			out.markInvalid(issue)
		}
		return out
	}

	command := commandFromArgvAs(out.nextCommandID(), argv, dialect)
	withShellWords(&command, words)
	if !out.appendCommand(command) {
		return out
	}
	if !command.ArgvComplete && !IsAwkCall(command) && !staticPOSIXWrappedAwkCall(command) {
		// A word that expands at run time: the program is not read on, as the
		// shell parser does not read it on for the bare call.
		return out
	}
	program := command.Program
	var (
		child         parseOutput
		nestedDialect = DialectNone
	)
	switch posixStaticWrapperSwitchKey(program) {
	case posixStaticWrapperKey:
		nestedArgv, ok, uncertain := staticPOSIXWrapperArgv(argv, program)
		if uncertain {
			out.markUnsupported(IssueUnsupportedConstruct)
			return out
		}
		if !ok {
			return out
		}
		cost := staticPOSIXWrapperDepthCost(argv)
		if wrapperDepth+cost > maxWrapperDepth {
			out.markLimit(IssueWrapperLimit)
			return out
		}
		var run []WrapperFact
		if cost == 0 {
			nestedArgv, run = staticPOSIXNeutralRun(nestedArgv)
		}
		child = analyzeStructuredArgvWords(
			nestedArgv,
			staticPOSIXWrappedWords(command.Arguments, argv, nestedArgv),
			out.nextID,
			wrapperDepth+cost,
			DialectPOSIX,
		)
		if len(run) > 0 {
			for i := range child.commands {
				child.commands[i].Wrappers = append(cloneWrapperFacts(run), child.commands[i].Wrappers...)
			}
		}
	case "su":
		nested, ok := exactRootSuCommand(command)
		if !ok {
			return out
		}
		// A generic structured exec schema authenticates argv boundaries, but
		// `su -c` introduces a second shell-language string that the tool owner
		// did not type separately. Retain its useful nested facts for fallback
		// detection without promoting the whole action to enforcement authority.
		out.markPartial(IssueUnsupportedConstruct)
		if wrapperDepth >= maxWrapperDepth {
			out.markLimit(IssueWrapperLimit)
			return out
		}
		nestedDialect = DialectPOSIX
		child = parsePOSIX(nested, out.nextID, wrapperDepth+1)
	case "awk", "gawk", "mawk", "nawk":
		// An awk program behind an exact wrapper (env, sudo, ...) reaches here as
		// argv: the shell commands it starts through system(), print | and
		// | getline are judged as the hook running them directly, as in the
		// shell parser (posix.go, GAP-0499). A command built at run time is
		// answered by the gateway at the unknown tier (awkprog.DynamicReason).
		body := AwkCall(command).Read().Body
		if body == "" {
			return out
		}
		if wrapperDepth >= maxWrapperDepth {
			out.markLimit(IssueWrapperLimit)
			return out
		}
		nestedDialect = DialectPOSIX
		child = parsePOSIX(body, out.nextID, wrapperDepth+1)
	case "eval":
		if len(argv) < 2 {
			return out
		}
		nested := strings.Join(argv[1:], " ")
		if strings.TrimSpace(nested) == "" {
			return out
		}
		if wrapperDepth >= maxWrapperDepth {
			out.markLimit(IssueWrapperLimit)
			return out
		}
		nestedDialect = DialectPOSIX
		child = parsePOSIX(nested, out.nextID, wrapperDepth+1)
	case "bash", "sh", "zsh", "dash", "ksh", "mksh":
		invocation := parsePOSIXShellInvocation(program, argv)
		if invocation.valid && invocation.noExec &&
			(invocation.mode == posixShellModeCommand ||
				invocation.mode == posixShellModeScript) {
			// Classification applies the preview only after it can prove that
			// the command is structurally isolated from pipelines and redirects.
			return out
		}
		if !invocation.valid ||
			invocation.mode != posixShellModeCommand ||
			invocation.commandIndex >= len(argv) ||
			strings.TrimSpace(argv[invocation.commandIndex]) == "" {
			out.markUnsupported(IssueUnsupportedConstruct)
			return out
		}
		if wrapperDepth >= maxWrapperDepth {
			out.markLimit(IssueWrapperLimit)
			return out
		}
		nestedDialect = DialectPOSIX
		child = parsePOSIX(
			argv[invocation.commandIndex],
			out.nextID,
			wrapperDepth+1,
		)
	default:
		nested, dialect, ok, unsafe := nestedCommand(argv, program)
		if unsafe {
			if _, exactScript := powerShellFileOperand(argv); exactScript {
				// The script bytes remain opaque, but -NoProfile plus an exact
				// absolute -File operand proves there is no nested command text
				// to parse at this boundary. Classification publishes the path.
				return out
			}
			out.markUnsupported(IssueUnsupportedConstruct)
			return out
		}
		if !ok {
			return out
		}
		if wrapperDepth >= maxWrapperDepth {
			out.markLimit(IssueWrapperLimit)
			return out
		}
		nestedDialect = dialect
		child = parseCommandAs(nested, nestedDialect, out.nextID, wrapperDepth+1)
	}

	// Exact wrappers determine their child's grammar. The argv envelope is
	// transport structure, not a conflicting command dialect.
	if nestedDialect != DialectNone {
		out.dialect = nestedDialect
	} else if child.dialect != DialectNone && child.dialect != DialectArgv {
		out.dialect = child.dialect
	}
	attachStructuredChild(&out, command, child)
	return out
}

// staticPOSIXNeutralRun reads the rest of a run of context-neutral wrappers
// (nice, time, timeout, nohup) in one walk: nested is the command at the end
// of the run, and run the wrappers in between, outermost first, as the
// wrapper facts each command of the end command's reading carries. Each
// wrapper of the run was a command of its own read one level deeper, and
// each level prepended and cloned the wrapper facts of every command below
// it: a 64-deep run, which spends no wrapper depth (substrate-1:GAP-0334),
// cost O(n^3) allocations per call, and the hook got slower with every call
// in one process (rel-1-0-10:GAP-0977). A wrapper the reading cannot unwrap
// exactly (an uncertain option, no command) ends the run, and the usual
// reading of that wrapper decides. The words of every wrapper of the run are
// static when the outer call's are (a suffix of its words), so the outer
// call's checks hold for them.
func staticPOSIXNeutralRun(nested []string) ([]string, []WrapperFact) {
	var run []WrapperFact
	for len(nested) >= 2 {
		program := commandProgram(nested[0])
		if _, neutral := posixContextNeutralWrappers[program]; !neutral {
			break
		}
		deeper, ok, uncertain := staticPOSIXWrapperArgv(nested, program)
		if !ok || uncertain || len(deeper) == 0 {
			break
		}
		run = append(run, WrapperFact{Executable: nested[0], Argv: nested})
		nested = deeper
	}
	return nested, run
}

func attachStructuredChild(
	out *parseOutput,
	command CommandFact,
	child parseOutput,
) {
	for i := range child.commands {
		if child.commands[i].ParentCommandID == 0 {
			child.commands[i].ParentCommandID = command.ID
			child.appendDataFlow(DataFlowFact{
				FromCommandID: child.commands[i].ID,
				ToCommandID:   command.ID,
				From:          DataStdout,
				To:            DataProcess,
			})
		}
		child.commands[i].Wrappers = append(
			[]WrapperFact{{Executable: command.Executable, Argv: cloneSlice(command.Argv)}},
			child.commands[i].Wrappers...,
		)
	}
	out.merge(child)
}

func commandFromArgv(id int64, argv []string) CommandFact {
	return commandFromArgvAs(id, argv, DialectArgv)
}

func commandFromArgvAs(id int64, argv []string, dialect Dialect) CommandFact {
	arguments := make([]ArgumentFact, len(argv))
	for i, value := range argv {
		arguments[i] = ArgumentFact{Value: value, Quote: QuoteNone}
	}
	return CommandFact{
		ID:           id,
		Dialect:      dialect,
		Effect:       EffectExecute,
		Executable:   argv[0],
		Program:      commandProgramForDialect(argv[0], dialect),
		Argv:         cloneSlice(argv),
		Arguments:    arguments,
		ArgvComplete: true,
	}
}

func nestedCommand(argv []string, program string) (string, Dialect, bool, bool) {
	switch program {
	case "bash", "sh", "zsh", "dash", "ksh", "mksh":
		commandIndex, ok, unsafe := posixShellCommandIndex(program, argv)
		if unsafe || !ok || commandIndex >= len(argv) ||
			strings.TrimSpace(argv[commandIndex]) == "" {
			return "", DialectPOSIX, false, true
		}
		return argv[commandIndex], DialectPOSIX, true, false
	case "powershell", "pwsh", "powershell.exe", "pwsh.exe":
		// A profile can execute commands before the statically supplied body.
		// Only unwrap when that ambient startup path is exactly disabled.
		noProfileSeen := false
		for i := 1; i < len(argv); i++ {
			option := strings.ToLower(argv[i])
			switch option {
			case "-encodedcommand", "-enc", "-e", "-file", "-f":
				return "", DialectPowerShell, false, true
			case "-command", "-c":
				if !noProfileSeen || i+1 >= len(argv) ||
					strings.TrimSpace(argv[i+1]) == "" ||
					argv[i+1] == "-" {
					return "", DialectPowerShell, false, true
				}
				// PowerShell joins every argument after -Command with spaces
				// into the body, so `pwsh -Command echo marker` runs
				// "echo marker" (GAP-2079). An empty argument is passed
				// differently across PowerShell versions, so it stays opaque.
				for _, argument := range argv[i+2:] {
					if argument == "" {
						return "", DialectPowerShell, false, true
					}
				}
				return strings.Join(argv[i+1:], " "), DialectPowerShell, true, false
			case "-noprofile":
				if noProfileSeen {
					return "", DialectPowerShell, false, true
				}
				noProfileSeen = true
			case "-noninteractive", "-nologo":
				continue
			case "-workingdirectory":
				// This option changes the nested command's path-resolution
				// context. Until wrapper-local cwd is represented in Facts,
				// parsing the child against Input.CWD would publish incorrect
				// authoritative paths.
				return "", DialectPowerShell, false, true
			case "-executionpolicy":
				i++
				if i >= len(argv) || strings.TrimSpace(argv[i]) == "" {
					return "", DialectPowerShell, false, true
				}
			default:
				return "", DialectPowerShell, false, true
			}
		}
		return "", DialectPowerShell, false, true
	case "cmd", "cmd.exe":
		// Command Processor AutoRun entries execute before /c unless /d is
		// present, so the nested body is not the complete action otherwise.
		disableAutoRunSeen := false
		for i := 1; i < len(argv); i++ {
			switch strings.ToLower(argv[i]) {
			case "/k":
				return "", DialectCMD, false, true
			case "/c":
				if !disableAutoRunSeen || i+2 != len(argv) ||
					strings.TrimSpace(argv[i+1]) == "" {
					return "", DialectCMD, false, true
				}
				return argv[i+1], DialectCMD, true, false
			case "/d":
				if disableAutoRunSeen {
					return "", DialectCMD, false, true
				}
				disableAutoRunSeen = true
			case "/q", "/s":
				continue
			default:
				return "", DialectCMD, false, true
			}
		}
		return "", DialectCMD, false, true
	}
	return "", DialectNone, false, false
}

type posixShellMode uint8

const (
	posixShellModeUnknown posixShellMode = iota
	posixShellModeStdin
	posixShellModeCommand
	posixShellModeScript
)

type posixShellInvocation struct {
	mode         posixShellMode
	commandIndex int
	scriptIndex  int
	noExec       bool
	posixMode    bool
	interactive  bool
	recognized   bool
	valid        bool
	// startupInput: valid is false only because the shell also runs
	// startup input (login, interactive or rc file) before the command
	// string; the command string is still what it runs after them.
	startupInput bool
}

func isolatedPOSIXCommand(out *parseOutput, command *CommandFact) bool {
	if out == nil || command == nil {
		return false
	}
	return isolatedPOSIXCommandFacts(out.commands, command)
}

func isolatedPOSIXCommandFacts(
	commands []CommandFact,
	command *CommandFact,
) bool {
	if command == nil {
		return false
	}
	commandsByID := make(map[int64]*CommandFact, len(commands))
	for index := range commands {
		candidate := &commands[index]
		if candidate.ID == 0 {
			return false
		}
		if _, duplicate := commandsByID[candidate.ID]; duplicate {
			return false
		}
		commandsByID[candidate.ID] = candidate
	}
	current, ok := commandsByID[command.ID]
	if !ok {
		return false
	}
	visited := make(map[int64]struct{}, len(commands))
	for {
		if current.ID == 0 {
			return false
		}
		if _, seen := visited[current.ID]; seen {
			return false
		}
		visited[current.ID] = struct{}{}
		if current.PipelineID != 0 || len(current.Redirects) != 0 {
			return false
		}
		if current.ParentCommandID == 0 {
			return true
		}
		parent, ok := commandsByID[current.ParentCommandID]
		if !ok || !exactTransparentPOSIXWrapper(parent, current) {
			return false
		}
		current = parent
	}
}

func exactTransparentPOSIXWrapper(
	command *CommandFact,
	child *CommandFact,
) bool {
	if command == nil || child == nil ||
		(command.Dialect != DialectPOSIX && command.Dialect != DialectArgv) ||
		command.Effect != EffectExecute || !command.ArgvComplete ||
		len(command.Argv) < 2 || command.Program == "" ||
		!exactCaseSensitivePOSIXProgram(command, command.Program) {
		return false
	}
	switch command.Program {
	case "env", "command", "builtin", "exec":
		nested, ok, uncertain := staticPOSIXWrapperArgv(
			command.Argv,
			command.Program,
		)
		return ok && !uncertain && equalStrings(nested, child.Argv)
	default:
		return false
	}
}

func exactCaseSensitivePOSIXProgram(
	command *CommandFact,
	program string,
) bool {
	if command == nil || program == "" || command.Executable == "" ||
		len(command.Argv) == 0 || command.Argv[0] != command.Executable ||
		strings.ContainsAny(command.Executable, `\:`) ||
		command.Executable != strings.ToLower(command.Executable) {
		return false
	}
	executable := command.Executable
	if strings.ContainsRune(executable, '/') {
		if !strings.HasPrefix(executable, "/") || path.Clean(executable) != executable ||
			path.Base(executable) != program {
			return false
		}
		trustedDirectory := false
		for _, directory := range []string{
			"/bin", "/sbin", "/usr/bin", "/usr/sbin",
		} {
			if path.Dir(executable) == directory {
				trustedDirectory = true
				break
			}
		}
		if !trustedDirectory {
			return false
		}
	} else if executable != program {
		return false
	}
	return command.Program == program &&
		command.Program == commandProgramForDialect(
			command.Executable,
			command.Dialect,
		)
}

func parsePOSIXShellInvocation(
	program string,
	argv []string,
) posixShellInvocation {
	program = strings.ToLower(program)
	if len(argv) == 0 {
		return posixShellInvocation{}
	}
	switch program {
	case "bash":
		return parseBashInvocation(argv)
	case "zsh":
		// Zsh unconditionally executes the system zshenv before any command,
		// script, or stdin body. No invocation flag disables that file, so argv
		// alone cannot prove the complete action.
		return posixShellInvocation{}
	case "sh", "dash", "ksh", "mksh":
		return parseConservativePOSIXShellInvocation(program, argv)
	default:
		return posixShellInvocation{}
	}
}

func parseBashInvocation(argv []string) posixShellInvocation {
	invocation := posixShellInvocation{
		mode:         posixShellModeStdin,
		commandIndex: -1,
		scriptIndex:  -1,
		recognized:   true,
		valid:        true,
	}
	forcedStdin := false
	interactive := false
	login := false
	noRC := false
	posixMode := false
	startupFile := false
	seenShortOption := false

	for index := 1; index < len(argv); {
		argument := argv[index]
		switch argument {
		case "-", "--":
			if index+1 == len(argv) || forcedStdin {
				invocation.mode = posixShellModeStdin
			} else {
				if argv[index+1] == "" {
					return posixShellInvocation{}
				}
				invocation.mode = posixShellModeScript
				invocation.scriptIndex = index + 1
			}
			return finishBashInvocation(
				invocation,
				interactive,
				login,
				noRC,
				posixMode,
				startupFile,
			)
		}

		if strings.HasPrefix(argument, "--") {
			if seenShortOption {
				return posixShellInvocation{}
			}
			switch argument {
			case "--login":
				login = true
				index++
			case "--noediting", "--noprofile", "--norc", "--posix",
				"--restricted", "--verbose":
				switch argument {
				case "--norc":
					noRC = true
				case "--posix":
					posixMode = true
				}
				index++
			case "--debugger":
				// The debugger profile is executable startup input with no
				// invocation flag that proves it disabled.
				return posixShellInvocation{}
			case "--rcfile", "--init-file":
				if index+1 >= len(argv) || argv[index+1] == "" {
					return posixShellInvocation{}
				}
				// Consume the value so it can never be mistaken for a script or
				// command. Keep the action non-authoritative because a later
				// interactive flag can make this file executable startup input.
				startupFile = true
				index += 2
			default:
				return posixShellInvocation{}
			}
			continue
		}

		if len(argument) > 1 &&
			(argument[0] == '-' || argument[0] == '+') {
			enable := argument[0] == '-'
			seenShortOption = true
			hasCommand := false
			valueOptions := make([]byte, 0, 2)
			for optionIndex := 1; optionIndex < len(argument); optionIndex++ {
				option := argument[optionIndex]
				switch option {
				case 'c':
					// Bash treats +c as command mode too, but it is undocumented
					// invocation syntax. Keep that form fail-closed.
					if !enable {
						return posixShellInvocation{}
					}
					hasCommand = true
				case 's':
					forcedStdin = enable
				case 'n':
					invocation.noExec = enable
				case 'i':
					interactive = enable
				case 'l':
					login = enable
				case 'o', 'O':
					valueOptions = append(valueOptions, option)
				default:
					if !strings.ContainsRune(
						"abefhkmprtuvxBCEHPT",
						rune(option),
					) {
						return posixShellInvocation{}
					}
				}
			}

			next := index + 1
			for _, option := range valueOptions {
				if next >= len(argv) || argv[next] == "" {
					return posixShellInvocation{}
				}
				value := argv[next]
				switch option {
				case 'o':
					if !applyBashNamedInvocationOption(
						&invocation,
						&posixMode,
						enable,
						value,
					) {
						return posixShellInvocation{}
					}
				case 'O':
					if !validBashShoptInvocationOption(value) {
						return posixShellInvocation{}
					}
				}
				next++
			}
			if hasCommand {
				if next >= len(argv) || strings.TrimSpace(argv[next]) == "" {
					return posixShellInvocation{}
				}
				invocation.mode = posixShellModeCommand
				invocation.commandIndex = next
				return finishBashInvocation(
					invocation,
					interactive,
					login,
					noRC,
					posixMode,
					startupFile,
				)
			}
			index = next
			continue
		}

		if argument == "" {
			return posixShellInvocation{}
		}
		if forcedStdin {
			invocation.mode = posixShellModeStdin
		} else {
			invocation.mode = posixShellModeScript
			invocation.scriptIndex = index
		}
		return finishBashInvocation(
			invocation,
			interactive,
			login,
			noRC,
			posixMode,
			startupFile,
		)
	}

	return finishBashInvocation(
		invocation,
		interactive,
		login,
		noRC,
		posixMode,
		startupFile,
	)
}

func finishBashInvocation(
	invocation posixShellInvocation,
	interactive bool,
	login bool,
	noRC bool,
	posixMode bool,
	startupFile bool,
) posixShellInvocation {
	invocation.interactive = interactive
	invocation.posixMode = posixMode
	// Login shells also execute a logout file, for which Bash has no matching
	// command-line disable. Interactive shells execute startup input unless an
	// order-valid --norc proves it disabled; POSIX mode substitutes ENV instead.
	if login || startupFile || interactive && (!noRC || posixMode) {
		invocation.valid = false
		invocation.startupInput = true
	}
	return invocation
}

func applyBashNamedInvocationOption(
	invocation *posixShellInvocation,
	posixMode *bool,
	enable bool,
	option string,
) bool {
	switch option {
	case "noexec":
		invocation.noExec = enable
		return true
	case "posix":
		*posixMode = enable
		return true
	case "allexport", "braceexpand", "emacs", "errexit", "errtrace",
		"functrace", "hashall", "histexpand", "history", "ignoreeof",
		"interactive-comments", "keyword", "monitor", "noclobber",
		"noglob", "nolog", "notify", "nounset", "onecmd", "physical",
		"pipefail", "privileged", "verbose", "vi", "xtrace":
		return true
	default:
		return false
	}
}

func validBashShoptInvocationOption(option string) bool {
	// Keep this to options present in all supported Bash generations. Unknown
	// or version-specific shopt names fail closed instead of minting authority.
	switch option {
	case "cdable_vars", "cdspell", "checkhash", "checkwinsize", "cmdhist",
		"dotglob", "execfail", "expand_aliases", "extdebug", "extglob",
		"extquote", "failglob", "force_fignore", "gnu_errfmt", "histappend",
		"histreedit", "histverify", "hostcomplete", "huponexit",
		"interactive_comments", "lithist", "mailwarn",
		"no_empty_cmd_completion", "nocaseglob", "nocasematch", "nullglob",
		"progcomp", "promptvars", "shift_verbose", "sourcepath", "xpg_echo":
		return true
	default:
		return false
	}
}

func parseConservativePOSIXShellInvocation(
	program string,
	argv []string,
) posixShellInvocation {
	invocation := posixShellInvocation{
		mode:         posixShellModeStdin,
		commandIndex: -1,
		scriptIndex:  -1,
		recognized:   true,
		valid:        true,
	}
	allowedOptions := conservativePOSIXShellShortOptions(program)
	if allowedOptions == "" {
		return posixShellInvocation{}
	}
	forcedStdin := false
	interactive := false
	login := false
	explicitStartup := false

	for index := 1; index < len(argv); index++ {
		argument := argv[index]
		switch argument {
		case "-", "--":
			if index+1 == len(argv) || forcedStdin {
				invocation.mode = posixShellModeStdin
			} else {
				if argv[index+1] == "" {
					return posixShellInvocation{}
				}
				invocation.mode = posixShellModeScript
				invocation.scriptIndex = index + 1
			}
			return finishConservativePOSIXShellInvocation(
				invocation,
				interactive,
				login,
				explicitStartup,
			)
		}
		if strings.HasPrefix(argument, "--") || len(argument) < 2 ||
			(argument[0] != '-' && argument[0] != '+') {
			if argument == "" {
				return posixShellInvocation{}
			}
			if argument[0] == '-' || argument[0] == '+' {
				return posixShellInvocation{}
			}
			if forcedStdin {
				invocation.mode = posixShellModeStdin
			} else {
				invocation.mode = posixShellModeScript
				invocation.scriptIndex = index
			}
			return finishConservativePOSIXShellInvocation(
				invocation,
				interactive,
				login,
				explicitStartup,
			)
		}

		enable := argument[0] == '-'
		hasCommand := false
		for optionIndex := 1; optionIndex < len(argument); optionIndex++ {
			option := argument[optionIndex]
			if !strings.ContainsRune(allowedOptions, rune(option)) {
				return posixShellInvocation{}
			}
			switch option {
			case 'c':
				if !enable {
					return posixShellInvocation{}
				}
				hasCommand = true
			case 's':
				forcedStdin = enable
			case 'n':
				invocation.noExec = enable
			case 'i':
				interactive = enable
			case 'l':
				login = enable
			case 'E':
				if program == "ksh" {
					explicitStartup = enable
				}
			}
		}
		if hasCommand {
			if index+1 >= len(argv) || strings.TrimSpace(argv[index+1]) == "" {
				return posixShellInvocation{}
			}
			invocation.mode = posixShellModeCommand
			invocation.commandIndex = index + 1
			return finishConservativePOSIXShellInvocation(
				invocation,
				interactive,
				login,
				explicitStartup,
			)
		}
	}

	return finishConservativePOSIXShellInvocation(
		invocation,
		interactive,
		login,
		explicitStartup,
	)
}

func conservativePOSIXShellShortOptions(program string) string {
	switch program {
	case "sh", "dash", "mksh":
		return "abceilmnsuvxC"
	case "ksh":
		return "abcefhiklmnprstuvxBCEGH"
	default:
		return ""
	}
}

func finishConservativePOSIXShellInvocation(
	invocation posixShellInvocation,
	interactive bool,
	login bool,
	explicitStartup bool,
) posixShellInvocation {
	invocation.interactive = interactive
	if interactive || login || explicitStartup {
		invocation.valid = false
		invocation.startupInput = true
	}
	return invocation
}

func posixShellCommandIndex(
	program string,
	argv []string,
) (int, bool, bool) {
	invocation := parsePOSIXShellInvocation(program, argv)
	if !invocation.valid {
		return 0, false, true
	}
	if invocation.mode != posixShellModeCommand {
		return 0, false, false
	}
	return invocation.commandIndex, true, false
}

func parseCommandAs(source string, dialect Dialect, startID int64, wrapperDepth int, context ...windowsParseContext) parseOutput {
	switch dialect {
	case DialectPowerShell:
		if len(context) != 0 {
			return parsePowerShellWithContext(source, startID, wrapperDepth, context[0])
		}
		return parsePowerShell(source, startID, wrapperDepth)
	case DialectCMD:
		return parseCMD(source, startID, wrapperDepth)
	case DialectPOSIX, DialectNone:
		return parsePOSIX(source, startID, wrapperDepth)
	case DialectPython:
		out := newParseOutput(DialectPython, startID)
		out.markUnsupported(IssueUnsupportedConstruct)
		return out
	default:
		out := newParseOutput(dialect, startID)
		out.markUnsupported(IssueUnsupportedConstruct)
		return out
	}
}

func argsExecutionTool(tool string) bool {
	if tool == "" || strings.TrimSpace(tool) != tool {
		return false
	}
	name := strings.ToLower(tool)
	if genericRawExecutionTool(name) {
		return true
	}
	switch name {
	case "aws_cli", "kubectl", "bash_command":
		return true
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe",
		"cmd", "cmd.exe",
		"bash", "sh", "zsh", "dash", "ksh", "mksh", "fish",
		"persist":
		return true
	default:
		return false
	}
}

func addToolArgumentFacts(out *parseOutput, tool string, extracted extractedInput) {
	if len(extracted.paths) == 0 && len(extracted.urls) == 0 &&
		len(extracted.patchChanges) == 0 && extracted.method == "" &&
		len(extracted.payload) == 0 {
		return
	}
	// Malformed or conflicting argument objects may retain statically safe
	// scalar fragments, but they cannot establish a complete tool schema.
	// Preserve the existing parse status without manufacturing tool semantics.
	if extracted.status != StatusComplete {
		return
	}
	semantics, known := lookupToolArgumentSemantics(tool)
	if !known {
		out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	hasOutboundPayload := extractedHasOutboundPayload(extracted.payload)
	hasOutboundBody := extractedHasOutboundBody(extracted.payload)
	badMethod := extracted.method != "" &&
		(!semantics.acceptsMethod || !knownHTTPMethod(extracted.method))
	missingPayload := semantics.requiresPayload && !hasOutboundBody
	if badMethod ||
		!toolPayloadFieldsAllowed(extracted.payload, semantics) ||
		missingPayload {
		out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	if semantics.acceptsHTTPPayload && hasOutboundPayload {
		semantics.networkAction = NetworkUpload
		semantics.networkOperation = OperationUpload
		semantics.flow = toolFlowPayloadUpload
	}

	projectedPaths, pathsValid := projectToolPaths(extracted, semantics)
	hasPaths := len(projectedPaths) > 0
	hasURLs := len(extracted.urls) > 0 && semantics.acceptsURLs
	if !pathsValid ||
		len(extracted.paths) > 0 && !semantics.acceptsPaths ||
		len(extracted.urls) > 0 && !semantics.acceptsURLs ||
		semantics.requiresPaths && !hasPaths ||
		semantics.requiresURLs && !hasURLs {
		out.markPartial(IssueUnknownOperandGrammar)
		return
	}
	if !hasPaths && !hasURLs {
		return
	}
	if len(out.commands) > 0 {
		out.markAmbiguous(IssueConflictingSources)
		return
	}

	toolArgv := []string{tool}
	if issue := validateArgv(toolArgv); issue != "" {
		if issue == IssueInputLimit {
			out.markLimit(issue)
		} else {
			out.markInvalid(issue)
		}
		return
	}
	command := commandFromArgv(out.nextCommandID(), toolArgv)
	addToolOperations(&command, semantics, extracted, projectedPaths, hasURLs)
	addOperation(&command, OperationExecute)
	if !out.appendCommand(command) {
		return
	}
	commandID := command.ID
	if out.dialect == DialectNone {
		out.dialect = DialectArgv
	}

	if hasPaths {
		for _, path := range projectedPaths {
			out.appendPath(PathFact{
				CommandID: commandID,
				Access:    path.access,
				Flavor:    pathFlavor(path.value),
				Value:     path.value,
			})
		}
	}
	if hasURLs {
		for _, rawURL := range extracted.urls {
			if fact, ok := networkURLFact(commandID, rawURL, semantics.networkAction); ok {
				out.appendNetwork(fact)
			} else {
				out.markPartial(IssueUnknownOperandGrammar)
			}
		}
	}
	if hasURLs && semantics.flow == toolFlowPayloadUpload {
		out.appendDataFlow(DataFlowFact{
			FromCommandID: commandID,
			From:          DataProcess,
			To:            DataNetwork,
		})
	} else if hasPaths && semantics.flow == toolFlowFileTransfer {
		out.appendDataFlow(DataFlowFact{
			ToCommandID: commandID,
			From:        DataFile,
			To:          DataProcess,
		})
		out.appendDataFlow(DataFlowFact{
			FromCommandID: commandID,
			From:          DataProcess,
			To:            DataFile,
		})
	} else if hasPaths && hasURLs {
		switch semantics.flow {
		case toolFlowUpload:
			out.appendDataFlow(DataFlowFact{
				ToCommandID: commandID,
				From:        DataFile,
				To:          DataProcess,
			})
			out.appendDataFlow(DataFlowFact{
				FromCommandID: commandID,
				From:          DataProcess,
				To:            DataNetwork,
			})
		case toolFlowDownload:
			out.appendDataFlow(DataFlowFact{
				ToCommandID: commandID,
				From:        DataNetwork,
				To:          DataProcess,
			})
			out.appendDataFlow(DataFlowFact{
				FromCommandID: commandID,
				From:          DataProcess,
				To:            DataFile,
			})
		}
	}
	enforceAnalyzeAuthority(out)
}

type toolFlow uint8

const (
	toolFlowNone toolFlow = iota
	toolFlowUpload
	toolFlowDownload
	toolFlowPayloadUpload
	toolFlowFileTransfer
)

type toolPathShape uint8

const (
	toolPathNone toolPathShape = iota
	toolPathInput
	toolPathBatchInput
	toolPathOutput
	toolPathTarget
	toolPathCopy
	toolPathMove
	toolPathPatch
)

type projectedToolPath struct {
	access PathAccess
	value  string
}

type toolArgumentSemantics struct {
	acceptsPaths       bool
	pathAccess         PathAccess
	pathOperation      OperationKind
	pathShape          toolPathShape
	acceptsURLs        bool
	networkAction      NetworkAction
	networkOperation   OperationKind
	requiresPaths      bool
	requiresURLs       bool
	requiresPayload    bool
	acceptsMethod      bool
	acceptsHTTPPayload bool
	acceptsContent     bool
	flow               toolFlow
	// readsContent is set on a tool that returns the content of the files it
	// searches (Grep, search_code): a content search is a read of every file
	// it names, as Read is (rel-1-0-10:GAP-2408). A tool that only lists the
	// names it matches (Glob, search_files) leaves it unset.
	readsContent bool
}

// PathTool reports whether tool is a reviewed file-path tool: one whose typed
// arguments name the files it reads, writes, appends to, copies or patches.
// Shell, network and unknown tools are not.
func PathTool(tool string) bool {
	semantics, known := lookupToolArgumentSemantics(tool)
	return known && semantics.acceptsPaths
}

// KnownTool reports a tool name actionfacts reads with its own argument
// semantics or runs as a command (a reviewed file, network or shell tool).
// A name outside it, such as an MCP tool, is read by internal/toolshape.
func KnownTool(tool string) bool {
	if _, known := lookupToolArgumentSemantics(tool); known {
		return true
	}
	return argsExecutionTool(tool)
}

func lookupToolArgumentSemantics(tool string) (toolArgumentSemantics, bool) {
	if tool == "" || strings.TrimSpace(tool) != tool {
		return toolArgumentSemantics{}, false
	}
	switch strings.ToLower(tool) {
	case "read",
		"readfile", "read_file", "read-file",
		"fsread", "fs_read", "fs-read", "fs.read", "fs.read_file",
		"fileread", "file_read", "file-read",
		"catfile", "cat_file", "cat-file",
		"openfile", "open_file", "open-file",
		"viewfile", "view_file", "view-file",
		"getfile", "get_file", "get-file":
		return pathToolSemantics(PathAccessRead, OperationRead), true
	case "applypatch", "apply_patch", "apply-patch":
		return toolArgumentSemantics{
			acceptsPaths:  true,
			pathShape:     toolPathPatch,
			requiresPaths: true,
		}, true
	case "write", "edit",
		"multiedit", "multi_edit", "multi-edit",
		"notebookedit", "notebook_edit", "notebook-edit",
		"writefile", "write_file", "write-file",
		"fswrite", "fs_write", "fs-write", "fs.write", "fs.write_file",
		"filewrite", "file_write", "file-write",
		"create", "createfile", "create_file", "create-file",
		"editfile", "edit_file", "edit-file":
		semantics := pathToolSemantics(PathAccessWrite, OperationWrite)
		semantics.acceptsContent = true
		return semantics, true
	case "appendfile", "append_file", "append-file":
		semantics := pathToolSemantics(PathAccessAppend, OperationAppend)
		semantics.acceptsContent = true
		return semantics, true
	case "deletefile", "delete_file", "delete-file",
		"removefile", "remove_file", "remove-file":
		return pathToolSemantics(PathAccessDelete, OperationDelete), true
	case "listfiles", "list_files", "list-files",
		"listdirectory", "list_directory", "list-directory":
		return pathToolSemantics(PathAccessList, OperationList), true
	case "get_file_info":
		return pathToolSemantics(PathAccessMetadata, OperationList), true
	case "grep", "search_code":
		semantics := pathToolSemantics(PathAccessRead, OperationSearch)
		semantics.readsContent = true
		return semantics, true
	case "search",
		"searchfiles", "search_files", "search-files",
		"filesearch", "file_search", "file-search",
		"glob", "globfiles", "glob_files", "glob-files":
		return pathToolSemantics(PathAccessRead, OperationSearch), true
	case "copyfile", "copy_file", "copy-file":
		return transferPathToolSemantics(OperationCopy, toolPathCopy), true
	case "movefile", "move_file", "move-file":
		return transferPathToolSemantics(OperationMove, toolPathMove), true
	case "decodefile", "decode_file", "decode-file":
		// This schema is deliberately byte-to-byte, with one exact input and
		// one exact output. Archive extraction is excluded because a destination
		// directory does not prove any member's derived identity.
		return transferPathToolSemantics(OperationDecode, toolPathCopy), true
	case "executefile", "execute_file", "execute-file":
		return pathToolSemantics(PathAccessExecute, OperationExecute), true
	case "webfetch", "web_fetch", "web-fetch",
		"httpfetch", "http_fetch", "http-fetch",
		"fetch",
		"fetchurl", "fetch_url", "fetch-url",
		"urlfetch", "url_fetch", "url-fetch",
		"httpget", "http_get", "http-get", "http.get":
		return networkToolSemantics(NetworkDownload, OperationFetch), true
	case "httprequest", "http_request", "http-request":
		semantics := networkToolSemantics(NetworkConnect, OperationConnect)
		semantics.acceptsMethod = true
		semantics.acceptsHTTPPayload = true
		return semantics, true
	case "webupload", "web_upload", "web-upload",
		"uploadurl", "upload_url", "upload-url",
		"httppost", "http_post", "http-post", "http.post":
		semantics := networkToolSemantics(NetworkUpload, OperationUpload)
		semantics.acceptsMethod = true
		semantics.acceptsHTTPPayload = true
		semantics.requiresPayload = true
		return semantics, true
	case "uploadfile", "upload_file", "upload-file":
		return toolArgumentSemantics{
			acceptsPaths:     true,
			pathAccess:       PathAccessRead,
			pathOperation:    OperationRead,
			pathShape:        toolPathInput,
			acceptsURLs:      true,
			networkAction:    NetworkUpload,
			networkOperation: OperationUpload,
			requiresPaths:    true,
			requiresURLs:     true,
			flow:             toolFlowUpload,
		}, true
	case "downloadfile", "download_file", "download-file":
		return toolArgumentSemantics{
			acceptsPaths:     true,
			pathAccess:       PathAccessWrite,
			pathOperation:    OperationWrite,
			pathShape:        toolPathOutput,
			acceptsURLs:      true,
			networkAction:    NetworkDownload,
			networkOperation: OperationFetch,
			requiresPaths:    true,
			requiresURLs:     true,
			flow:             toolFlowDownload,
		}, true
	case "fs.read_batch":
		return toolArgumentSemantics{
			acceptsPaths:  true,
			pathAccess:    PathAccessRead,
			pathOperation: OperationRead,
			pathShape:     toolPathBatchInput,
			requiresPaths: true,
		}, true
	default:
		return toolArgumentSemantics{}, false
	}
}

func pathToolSemantics(access PathAccess, operation OperationKind) toolArgumentSemantics {
	shape := toolPathTarget
	switch access {
	case PathAccessRead, PathAccessList:
		shape = toolPathInput
	case PathAccessWrite, PathAccessAppend:
		shape = toolPathOutput
	}
	return toolArgumentSemantics{
		acceptsPaths:  true,
		pathAccess:    access,
		pathOperation: operation,
		pathShape:     shape,
		requiresPaths: true,
	}
}

func transferPathToolSemantics(
	operation OperationKind,
	shape toolPathShape,
) toolArgumentSemantics {
	return toolArgumentSemantics{
		acceptsPaths:  true,
		pathOperation: operation,
		pathShape:     shape,
		requiresPaths: true,
		flow:          toolFlowFileTransfer,
	}
}

func networkToolSemantics(action NetworkAction, operation OperationKind) toolArgumentSemantics {
	return toolArgumentSemantics{
		acceptsURLs:      true,
		networkAction:    action,
		networkOperation: operation,
		requiresURLs:     true,
	}
}

func toolPayloadFieldsAllowed(
	fields []extractedPayload,
	semantics toolArgumentSemantics,
) bool {
	for _, field := range fields {
		switch field.key {
		case "content":
			if !semantics.acceptsContent && !semantics.acceptsHTTPPayload {
				return false
			}
		case "body", "data", "payload", "headers":
			if !semantics.acceptsHTTPPayload {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func extractedHasOutboundPayload(fields []extractedPayload) bool {
	for _, field := range fields {
		if field.nonEmpty {
			return true
		}
	}
	return false
}

func extractedHasOutboundBody(fields []extractedPayload) bool {
	for _, field := range fields {
		if field.key != "headers" && field.nonEmpty {
			return true
		}
	}
	return false
}

func knownHTTPMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
		"CONNECT", "TRACE":
		return true
	default:
		return false
	}
}

func projectToolPaths(
	extracted extractedInput,
	semantics toolArgumentSemantics,
) ([]projectedToolPath, bool) {
	switch semantics.pathShape {
	case toolPathNone:
		return nil, len(extracted.paths) == 0
	case toolPathInput:
		path, ok := extracted.singlePathArgument("path", "filepath", "target", "source")
		if !ok {
			return nil, false
		}
		return []projectedToolPath{{access: semantics.pathAccess, value: path.value}}, true
	case toolPathBatchInput:
		if len(extracted.paths) == 0 {
			return nil, false
		}
		paths := make([]projectedToolPath, 0, len(extracted.paths))
		for _, path := range extracted.paths {
			if path.key != "path" || path.value == "" {
				return nil, false
			}
			paths = append(paths, projectedToolPath{
				access: semantics.pathAccess,
				value:  path.value,
			})
		}
		return paths, true
	case toolPathOutput:
		path, ok := extracted.singlePathArgument("path", "filepath", "target", "destination")
		if !ok {
			return nil, false
		}
		return []projectedToolPath{{access: semantics.pathAccess, value: path.value}}, true
	case toolPathTarget:
		path, ok := extracted.singlePathArgument("path", "filepath", "target")
		if !ok {
			return nil, false
		}
		return []projectedToolPath{{access: semantics.pathAccess, value: path.value}}, true
	case toolPathCopy, toolPathMove:
		source, destination, ok := extracted.sourceDestinationArguments()
		if !ok {
			return nil, false
		}
		paths := []projectedToolPath{
			{access: PathAccessRead, value: source},
			{access: PathAccessWrite, value: destination},
		}
		if semantics.pathShape == toolPathMove {
			paths = append(paths, projectedToolPath{
				access: PathAccessDelete,
				value:  source,
			})
		}
		return paths, true
	case toolPathPatch:
		if !extracted.patchSet || len(extracted.patchChanges) == 0 ||
			len(extracted.paths) != 0 {
			return nil, false
		}
		paths := make([]projectedToolPath, 0, len(extracted.patchChanges))
		for _, change := range extracted.patchChanges {
			paths = append(paths, projectedToolPath{
				access: change.access,
				value:  change.path,
			})
		}
		return paths, true
	default:
		return nil, false
	}
}

func addToolOperations(
	command *CommandFact,
	semantics toolArgumentSemantics,
	extracted extractedInput,
	paths []projectedToolPath,
	hasURLs bool,
) {
	if semantics.pathShape == toolPathPatch {
		for _, candidate := range paths {
			switch candidate.access {
			case PathAccessWrite:
				addOperation(command, OperationWrite)
			case PathAccessDelete:
				addOperation(command, OperationDelete)
			}
		}
		if extracted.patchMove {
			addOperation(command, OperationMove)
		}
	} else if len(paths) > 0 {
		addOperation(command, semantics.pathOperation)
		if semantics.readsContent {
			addOperation(command, OperationRead)
		}
	}
	if hasURLs {
		addOperation(command, semantics.networkOperation)
	}
}

func validateArgv(argv []string) IssueCode {
	if len(argv) == 0 {
		return ""
	}
	if len(argv) > maxArgvItems {
		return IssueInputLimit
	}
	total := 0
	for _, arg := range argv {
		if !utf8.ValidString(arg) {
			return IssueInvalidUTF8
		}
		if len(arg) > maxScalarBytes {
			return IssueInputLimit
		}
		if strings.IndexByte(arg, 0) >= 0 {
			return IssueInvalidSyntax
		}
		total += len(arg)
		if total > maxArgvBytes {
			return IssueInputLimit
		}
	}
	if strings.TrimSpace(argv[0]) == "" || strings.TrimSpace(argv[0]) != argv[0] {
		return IssueInvalidSyntax
	}
	return ""
}

func commandMatchesArgv(
	command string,
	argv []string,
	tool string,
	hint Dialect,
) (match bool, comparable bool) {
	if len(argv) == 0 {
		return false, false
	}
	// Mixed raw grammar signals affect whether a command-only input is
	// authoritative, but they do not by themselves prove that two supplied
	// representations conflict. Use the inferred owner solely to compare the
	// raw command with the trusted argv structure.
	dialect, _ := chooseRawCommandDialect(tool, hint, command)
	nested, _, ok, unsafe := nestedCommand(
		argv,
		commandProgramForDialect(argv[0], dialect),
	)
	if unsafe {
		// An opaque wrapper cannot prove that its raw and structured sources
		// conflict. It also cannot let the structured source restore
		// authority, so keep the comparison fail-closed and incomparable.
		return false, false
	}
	if ok && nested == command {
		return true, true
	}
	parsed := parseCommandAs(command, dialect, 1, 0)
	structured := analyzeStructuredArgv(argv, 1, 0, dialect)
	classifyOutput(&parsed)
	classifyOutput(&structured)
	if parsed.status == StatusComplete &&
		structured.status == StatusComplete {
		return equivalentCommandStructure(parsed, structured), true
	}
	if !staticCommandStructureComparable(parsed) ||
		!staticCommandStructureComparable(structured) {
		return false, false
	}
	if !equivalentStaticCommandStructure(parsed, structured) {
		return false, true
	}
	// Equal static argv is insufficient to prove semantic equivalence when
	// either source used unsupported syntax. Keep the action non-authoritative
	// without incorrectly labelling the sources as conflicting.
	return false, false
}

// A partial semantic classification can still have fully static command
// structure. That structure is safe to compare even when unsupported operands
// prevent comparison of the derived path, network, or operation projections.
func staticCommandStructureComparable(out parseOutput) bool {
	switch out.status {
	case StatusComplete, StatusPartial:
	default:
		return false
	}
	if len(out.commands) == 0 {
		return false
	}
	for _, command := range out.commands {
		if (command.Kind != "" && command.Kind != CommandKindProcess) ||
			!command.ArgvComplete {
			return false
		}
	}
	return true
}

func equivalentStaticCommandStructure(left, right parseOutput) bool {
	if len(left.commands) != len(right.commands) {
		return false
	}
	for index := range left.commands {
		leftCommand := left.commands[index]
		rightCommand := right.commands[index]
		if leftCommand.ID != rightCommand.ID ||
			leftCommand.ParentCommandID != rightCommand.ParentCommandID ||
			leftCommand.PipelineID != rightCommand.PipelineID ||
			leftCommand.Kind != rightCommand.Kind ||
			leftCommand.Dialect != rightCommand.Dialect ||
			leftCommand.Effect != rightCommand.Effect ||
			!equivalentCommandExecutable(
				leftCommand.Executable,
				rightCommand.Executable,
				leftCommand.Dialect,
			) ||
			!equivalentCommandArgv(
				leftCommand.Argv,
				rightCommand.Argv,
				leftCommand.Dialect,
			) ||
			!equalComparableSlices(
				leftCommand.Redirects,
				rightCommand.Redirects,
			) ||
			len(leftCommand.Wrappers) != len(rightCommand.Wrappers) {
			return false
		}
		for wrapperIndex := range leftCommand.Wrappers {
			leftWrapper := leftCommand.Wrappers[wrapperIndex]
			rightWrapper := rightCommand.Wrappers[wrapperIndex]
			if !equivalentCommandExecutable(
				leftWrapper.Executable,
				rightWrapper.Executable,
				leftCommand.Dialect,
			) ||
				!equivalentCommandArgv(
					leftWrapper.Argv,
					rightWrapper.Argv,
					leftCommand.Dialect,
				) {
				return false
			}
		}
	}
	return true
}

func equivalentCommandExecutable(left, right string, dialect Dialect) bool {
	switch dialect {
	case DialectPowerShell, DialectCMD:
		return equivalentWindowsExecutableIdentity(left, right)
	default:
		return left == right
	}
}

func equivalentWindowsExecutableIdentity(left, right string) bool {
	if left == "" || right == "" {
		return left == right
	}
	if strings.TrimSpace(left) != left ||
		strings.TrimSpace(right) != right {
		return false
	}

	leftPath, leftIsPath := comparableWindowsExecutablePath(left)
	rightPath, rightIsPath := comparableWindowsExecutablePath(right)
	if leftIsPath || rightIsPath {
		// Full paths are comparable only inside the parser's closed trusted
		// executable roots. This permits a trusted resolved argv0 to agree
		// with its basename without equating arbitrary same-named binaries.
		if leftIsPath && !trustedExecutablePath(leftPath) ||
			rightIsPath && !trustedExecutablePath(rightPath) {
			return false
		}
		if leftIsPath && rightIsPath {
			return strings.EqualFold(leftPath, rightPath)
		}
	}

	leftBase := windowsExecutable(left)
	rightBase := windowsExecutable(right)
	return leftBase != "" && rightBase != "" &&
		strings.EqualFold(leftBase, rightBase)
}

func comparableWindowsExecutablePath(value string) (string, bool) {
	normalized := strings.ReplaceAll(value, `\`, "/")
	isPath := strings.Contains(normalized, "/") ||
		len(normalized) >= 2 &&
			isASCIILetter(normalized[0]) &&
			normalized[1] == ':'
	return normalized, isPath
}

func equivalentCommandArgv(left, right []string, dialect Dialect) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if index == 0 &&
			equivalentCommandExecutable(
				left[index],
				right[index],
				dialect,
			) {
			continue
		}
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func equivalentCommandStructure(left, right parseOutput) bool {
	if len(left.commands) != len(right.commands) ||
		!equalComparableSlices(left.paths, right.paths) ||
		!equalComparableSlices(left.network, right.network) ||
		!equalComparableSlices(left.dataFlows, right.dataFlows) ||
		!equalComparableSlices(left.artifacts, right.artifacts) {
		return false
	}
	for index := range left.commands {
		if !equivalentCommandFact(left.commands[index], right.commands[index]) {
			return false
		}
	}
	return true
}

func equivalentCommandFact(left, right CommandFact) bool {
	if left.ID != right.ID ||
		left.ParentCommandID != right.ParentCommandID ||
		left.PipelineID != right.PipelineID ||
		left.Kind != right.Kind ||
		left.Dialect != right.Dialect ||
		left.Effect != right.Effect ||
		!equivalentCommandExecutable(
			left.Executable,
			right.Executable,
			left.Dialect,
		) ||
		left.Program != right.Program ||
		left.ArgvComplete != right.ArgvComplete ||
		left.LiteralStdin != right.LiteralStdin ||
		left.LiteralStdinView != right.LiteralStdinView ||
		left.LiteralStdinComplete != right.LiteralStdinComplete ||
		left.LiteralStdinAmbiguous != right.LiteralStdinAmbiguous ||
		!equivalentCommandArgv(left.Argv, right.Argv, left.Dialect) ||
		!equalComparableSlices(left.Operations, right.Operations) ||
		!equalComparableSlices(left.Redirects, right.Redirects) ||
		len(left.Arguments) != len(right.Arguments) ||
		len(left.Wrappers) != len(right.Wrappers) {
		return false
	}
	for index := range left.Arguments {
		valuesEqual := left.Arguments[index].Value ==
			right.Arguments[index].Value
		if index == 0 {
			valuesEqual = equivalentCommandExecutable(
				left.Arguments[index].Value,
				right.Arguments[index].Value,
				left.Dialect,
			)
		}
		if !valuesEqual ||
			left.Arguments[index].Expands != right.Arguments[index].Expands {
			return false
		}
	}
	for index := range left.Wrappers {
		if !equivalentCommandExecutable(
			left.Wrappers[index].Executable,
			right.Wrappers[index].Executable,
			left.Dialect,
		) ||
			!equivalentCommandArgv(
				left.Wrappers[index].Argv,
				right.Wrappers[index].Argv,
				left.Dialect,
			) {
			return false
		}
	}
	return true
}

func equalComparableSlices[T comparable](left, right []T) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func enforceAnalyzeAuthority(out *parseOutput) {
	for index := range out.commands {
		command := &out.commands[index]
		if command.ArgvComplete {
			if issue := validateArgv(command.Argv); issue != "" {
				command.ArgvComplete = false
				command.Executable = ""
				command.Program = ""
				command.Effect = EffectUncertain
				command.Operations = nil
				if issue == IssueInputLimit {
					out.markLimit(issue)
				} else {
					out.markInvalid(issue)
				}
				continue
			}
		}
		expectedProgram := commandProgramForDialect(
			command.Executable,
			command.Dialect,
		)
		if command.Executable != "" &&
			(command.Program == "" || command.Program != expectedProgram) {
			command.Program = ""
			command.Effect = EffectUncertain
			out.markPartial(IssueUnknownOperandGrammar)
		}
		if command.Effect == EffectUncertain {
			out.markPartial(IssueUnsupportedConstruct)
		}
		switch command.Program {
		case "source", ".":
			out.markPartial(IssueOpaqueArtifact)
		case "bash", "sh", "zsh", "dash", "ksh", "mksh":
			if exactPOSIXLiteralPasswordChangeTrailingShell(out, command) {
				continue
			}
			if exactPOSIXPipelineStdinInterpreter(out, command) ||
				exactPOSIXShellPreviewInvocation(command) {
				continue
			}
			invocation := parsePOSIXShellInvocation(
				command.Program,
				command.Argv,
			)
			if invocation.valid && invocation.mode == posixShellModeCommand {
				if !invocation.noExec || command.Effect == EffectPreview {
					continue
				}
				out.markPartial(IssueUnsupportedConstruct)
				continue
			}
			if invocation.valid && invocation.mode == posixShellModeScript &&
				invocation.noExec && command.Effect == EffectPreview {
				continue
			}
			if _, script := exactPOSIXShellScriptOperand(
				command.Program,
				command.Argv,
			); script {
				out.markPartial(IssueOpaqueArtifact)
			} else {
				out.markPartial(IssueUnsupportedConstruct)
			}
		case "fish":
			out.markPartial(IssueUnsupportedConstruct)
		case "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe":
			if _, script := powerShellFileOperand(command.Argv); script {
				out.markPartial(IssueOpaqueArtifact)
				continue
			}
			_, _, ok, unsafe := nestedCommand(
				command.Argv,
				command.Program,
			)
			if unsafe || !ok {
				out.markPartial(IssueUnsupportedConstruct)
			}
		}
	}
}

func validDialect(dialect Dialect) bool {
	switch dialect {
	case "", DialectNone, DialectArgv, DialectPOSIX, DialectPowerShell,
		DialectCMD, DialectPython:
		return true
	default:
		return false
	}
}

func validateScalar(value string, max int) IssueCode {
	if len(value) > max {
		return IssueInputLimit
	}
	if !utf8.ValidString(value) {
		return IssueInvalidUTF8
	}
	if strings.IndexByte(value, 0) >= 0 {
		return IssueInvalidSyntax
	}
	return ""
}

func validateToolName(value string) IssueCode {
	if issue := validateScalar(value, maxScalarBytes); issue != "" {
		return issue
	}
	if value != "" && strings.TrimSpace(value) != value {
		return IssueInvalidSyntax
	}
	return ""
}

func validScalar(value string, max int) bool {
	return validateScalar(value, max) == ""
}

func validateCommandText(value string) IssueCode {
	if shellparse.TooDeep(value) {
		// Past the reading bounds; a nesting this deep never reaches the
		// recursive shell parsers (GAP-2537).
		return IssueInputLimit
	}
	return validatePatchToolCommandText(value)
}

// validatePatchToolCommandText validates the command text of an apply_patch
// call. That text is a patch envelope (file content), so the shell nesting
// bound does not make it over-limit: a patch adding ordinary text with many
// unclosed (, { or [ (ANSI colour escapes) is read by its targets, and every
// shell reader still parses it through shellparse.Reader (GAP-2561).
func validatePatchToolCommandText(value string) IssueCode {
	if len(value) > maxCommandBytes {
		return IssueInputLimit
	}
	if !utf8.ValidString(value) {
		return IssueInvalidUTF8
	}
	if strings.TrimSpace(value) == "" {
		return IssueInvalidSyntax
	}
	for _, char := range value {
		if unicode.IsControl(char) && char != '\t' && char != '\n' && char != '\r' {
			return IssueInvalidSyntax
		}
	}
	return ""
}

func safeScalar(value string, max int) string {
	if !validScalar(value, max) {
		return ""
	}
	return value
}

func safeToolName(value string) string {
	if validateToolName(value) != "" {
		return ""
	}
	return value
}

// issuesNarrowed reports a partial parse of the trusted-home rewrite that
// knows no less than the partial parse of the command as sent: it drops an
// issue of the original and adds none, because the rewrite only made the
// home words exact and what else stays unknown (a program with no operand
// grammar, as in `make > ~/f`) stays partial the same way, so its static
// redirect targets keep their path facts (GAP-2225). A dynamic home word can
// also stop the original parse at a wrapper before its child (`env make >
// ~/f`, `sudo make > ~/f`): once the rewrite drops that dynamic_word issue,
// the child may add only the program-grammar issues that the absolute
// spelling of the same command has too (GAP-2225 RV12-1).
func issuesNarrowed(resolved, original parseOutput) bool {
	if resolved.status != StatusPartial {
		return false
	}
	dropped := false
	for _, issue := range original.issues {
		if !slices.Contains(resolved.issues, issue) {
			dropped = true
		}
	}
	dynamicDropped := slices.Contains(original.issues, IssueDynamicWord) &&
		!slices.Contains(resolved.issues, IssueDynamicWord)
	for _, issue := range resolved.issues {
		if slices.Contains(original.issues, issue) {
			continue
		}
		if dynamicDropped && (issue == IssueUnknownOperandGrammar || issue == IssueUnsupportedConstruct) {
			continue
		}
		return false
	}
	return dropped
}

// rewritePlacesHomeOperandsOnly reports a home rewrite of a PowerShell or
// cmd call whose parse stays partial for another word of the call, and
// differs from the original only by the home operands it placed: no issue
// the original did not have, the same commands, more path facts. Another
// dynamic word (a delay-bind script block -Body {$_}, a variable) dropped
// the rewrite, so Get-Content $env:USERPROFILE\.aws\credentials | Out-String
// | Invoke-WebRequest ... -Body {$_} had no read of the credentials at all
// and was allowed in every pack, where the same call with the path written
// out was judged (rel-1-0-10:GAP-2136). The rewrite names the same files the
// original names, so it only adds facts.
func rewritePlacesHomeOperandsOnly(resolved, original parseOutput) bool {
	if resolved.status != StatusPartial || original.status != StatusPartial ||
		len(resolved.commands) != len(original.commands) || len(resolved.paths) <= len(original.paths) {
		return false
	}
	for _, issue := range resolved.issues {
		if !slices.Contains(original.issues, issue) {
			return false
		}
	}
	for i := range resolved.commands {
		if resolved.commands[i].Program != original.commands[i].Program {
			return false
		}
	}
	return true
}

// rewriteKeepsOnlyStaticGlobs reports a home rewrite whose parse is left
// partial only by static pathname patterns: `rm -rf $HOME/.defenseclaw/*`
// then has the facts of `rm -rf <home>/.defenseclaw/*`, whose pattern the
// owners read from StaticGlob, while the HOME spelling had no static
// spelling at all (GAP-2047).
func rewriteKeepsOnlyStaticGlobs(resolved parseOutput) bool {
	if resolved.status != StatusPartial || len(resolved.commands) == 0 {
		return false
	}
	// A pattern operand is a dynamic word, and the command reading it
	// an unsupported construct, exactly as for the absolute spelling.
	for _, issue := range resolved.issues {
		if issue != IssueDynamicWord && issue != IssueUnsupportedConstruct {
			return false
		}
	}
	globs := 0
	for _, command := range resolved.commands {
		for _, argument := range command.Arguments {
			if !argument.Expands {
				continue
			}
			if argument.StaticGlob == "" {
				return false
			}
			globs++
		}
	}
	return globs != 0
}

// rewriteKeepsOnlyOperandGrammar reports a home rewrite of a long option's
// attached $HOME value (`git --work-tree=$HOME/.defenseclaw clean -fdx`)
// whose parse is left partial only because the program's operand grammar
// is not modelled, with no dynamic or expanding word. The absolute
// spelling parses the same way and keeps its argv, so the $HOME spelling
// gets the same words (GAP-2047 row d); before, the value had no static
// spelling and no state check could read it.
func rewriteKeepsOnlyOperandGrammar(resolved parseOutput) bool {
	if resolved.status != StatusPartial || len(resolved.commands) == 0 {
		return false
	}
	for _, issue := range resolved.issues {
		if issue != IssueUnknownOperandGrammar {
			return false
		}
	}
	for _, command := range resolved.commands {
		for _, argument := range command.Arguments {
			if argument.Expands {
				return false
			}
		}
	}
	return true
}

// findRewriteKeepsOnlyEmbeddedPartial reports a home rewrite whose parse is
// find commands, alone or piped into xargs, left partial only by the
// command find or xargs runs (GAP-2122). The shell expands the starting
// points before find runs, so they are exact even though that command is
// not read, and the rewrite gives the "~" and $HOME spellings the facts of
// the absolute spelling.
func findRewriteKeepsOnlyEmbeddedPartial(resolved parseOutput) bool {
	if resolved.status != StatusPartial || len(resolved.commands) == 0 {
		return false
	}
	for _, issue := range resolved.issues {
		if issue != IssueUnsupportedConstruct && issue != IssueUnknownOperandGrammar {
			return false
		}
	}
	finds := 0
	for _, command := range resolved.commands {
		if IsEmbeddedProgramCommand(command) {
			// The program of a find or xargs, read on its own words and
			// complete (GAP-2304).
			continue
		}
		switch command.Program {
		case "find":
			finds++
		case "xargs",
			// pass-through stages between find and xargs and the
			// wrappers of an xargs (pod check8)
			"tee", "cat", "grep", "sort", "head", "tail",
			"sudo", "doas", "env", "nice", "nohup", "command", "stdbuf", "ionice":
		default:
			return false
		}
	}
	return finds != 0
}
