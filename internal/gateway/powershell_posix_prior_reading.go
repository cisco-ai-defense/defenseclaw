// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// powerShellPOSIXPriorReading judges the earlier POSIX reading of every
// forced Windows PowerShell call. A complete source can add a finding but
// cannot replace that reading. Each launched stdin or script source is
// accounted for separately, using PowerShell's literal values before the
// child's POSIX grammar reads them.
func powerShellPOSIXPriorReading(parent context.Context, request trustedActionRequest, facts actionfacts.Facts) func([]RuleFinding) []RuleFinding {
	if !request.Input.WindowsHookHost || !request.windowsDialectReadings || request.readingTwin ||
		request.Input.DialectHint != actionfacts.DialectPowerShell ||
		!actionfacts.HasPowerShellPOSIXLauncher(facts) {
		return nil
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return nil
	}
	_, strictStdinBody := actionfacts.ProvedLiteralPOSIXStdinProgram(command)
	stdinBodyProved := strictStdinBody || powerShellPOSIXPowerShellEchoStdinProof(facts)
	prior := windowsReadingTwin(request)
	prior.Input.Tool = "Bash"
	prior.Input.DialectHint = actionfacts.DialectPOSIX
	var bodyReadings []trustedActionRequest
	var scripts []struct {
		path          string
		optional      bool
		directProgram bool
		wslCapable    bool
	}
	stdinRead := false
	unread := actionfacts.PowerShellPOSIXChildUnread(facts)
	for _, source := range actionfacts.PowerShellPOSIXSources(facts) {
		if source.Unread {
			unread = true
			continue
		}
		if source.Stdin && !stdinBodyProved {
			// PowerShell and POSIX must agree on the producer's exact bytes
			// before either the child body or the stdin marker is discharged.
			unread = true
			continue
		}
		if source.BodyKnown {
			stdinRead = stdinRead || source.Stdin
			bodies := []string{source.Body}
			if mapped, ok := actionfacts.MSYSDrivePathTwin(source.Body, facts.ActiveHome); ok {
				bodies = append(bodies, mapped)
			}
			if source.WSLCapable {
				bodies = append(bodies, actionfacts.WSLDriveBodyTwins(source.Body, facts.ActiveHome)...)
			}
			for _, body := range bodies {
				child := windowsReadingTwin(request)
				child.readingTwin = false
				child.Input.Tool, child.Input.Command = "Bash", body
				child.Input.Args, child.Input.Argv = nil, nil
				child.Input.DialectHint = actionfacts.DialectPOSIX
				child.LegacyText = body
				bodyReadings = append(bodyReadings, child)
			}
			if source.Path == "" {
				continue
			}
		}
		if source.Path != "" {
			if path := powerShellPOSIXScriptPath(source.Path, facts.CWD); path != "" {
				scripts = append(scripts, struct {
					path          string
					optional      bool
					directProgram bool
					wslCapable    bool
				}{path, source.OptionalPath, source.DirectProgram, source.WSLCapable})
			} else {
				// An optional old Windows file has no local path on a POSIX
				// decision host. The proved write body remains the only source.
				foreignWindowsCWD := runtime.GOOS != "windows" &&
					(facts.CWD == "" || len(facts.CWD) >= 2 && facts.CWD[1] == ':')
				if !source.DirectProgram && (!source.OptionalPath || !foreignWindowsCWD) {
					unread = true
				}
			}
		}
	}
	for _, body := range actionfacts.PowerShellPOSIXWSLChildBodies(facts) {
		child := windowsReadingTwin(request)
		child.readingTwin = false
		child.Input.Tool, child.Input.Command = "Bash", body
		child.Input.Args, child.Input.Argv = nil, nil
		child.Input.DialectHint = actionfacts.DialectPOSIX
		child.LegacyText = body
		bodyReadings = append(bodyReadings, child)
	}
	return func(findings []RuleFinding) []RuleFinding {
		for _, reading := range bodyReadings {
			reading.windowsShellDialect, reading.windowsPowerShellReading, reading.posixReadingTwin = false, nil, false
			proofs := trustedToolCallLaneFindings(parent, reading, dispatchTrustedAction(parent, reading), "", false)
			for _, proof := range proofs {
				if proof.RuleID == parseFailureRuleID || proof.proof.kind == findingProofEvaluationFailure {
					unread = true
				}
				if proof.proof.kind != findingProofEvaluationFailure {
					findings = withRaiseOnlyTwinFindings(findings, []RuleFinding{proof})
				}
			}
		}
		if len(scripts) > 0 {
			if parent == nil {
				parent = context.Background()
			}
			artifactCtx, cancel := context.WithTimeout(parent, promotedArtifactHookBudget)
			defer cancel()
			for _, script := range scripts {
				hint := actionfacts.DialectPOSIX
				if script.directProgram {
					hint = actionfacts.DialectNone
				}
				body, dialect, ok, late := readPromotedArtifactBounded(artifactCtx, script.path, hint)
				if !ok {
					if late {
						unread = true
						continue
					}
					if script.directProgram {
						// Match the ordinary direct-program reader: an unknown
						// or non-script executable cannot be parsed as shell. A
						// missing path stays uncertain: no old body proves what a
						// path supplied at execution time could contain.
						if powerShellPOSIXDirectProgramMissing(script.path, request.Input.WindowsHookHost) {
							unread = true
						}
						continue
					}
					if script.optional {
						if _, err := os.Stat(script.path); os.IsNotExist(err) {
							continue
						}
					}
					unread = true
					continue
				}
				analysisBody := string(promotedArtifactAnalysisBody(body))
				bodies := []string{analysisBody}
				mappedCount := 0
				if script.wslCapable && dialect == actionfacts.DialectPOSIX {
					twins := actionfacts.WSLDriveBodyTwins(analysisBody, facts.ActiveHome)
					mappedCount = len(twins)
					bodies = append(twins, analysisBody)
				}
				for index, scriptBody := range bodies {
					reading := windowsReadingTwin(request)
					reading.readingTwin = false
					reading.Input.Tool, reading.Input.Command = "Bash", scriptBody
					reading.Input.Args, reading.Input.Argv = nil, nil
					reading.Input.DialectHint = dialect
					reading.LegacyText = scriptBody
					reading.ArtifactBody = true
					reading.windowsShellDialect, reading.windowsPowerShellReading, reading.posixReadingTwin = false, nil, false
					for _, proof := range trustedToolCallLaneFindings(parent, reading, dispatchTrustedAction(parent, reading), "", false) {
						if proof.RuleID == parseFailureRuleID || proof.proof.kind == findingProofEvaluationFailure {
							unread = true
						}
						if proof.proof.kind != findingProofEvaluationFailure {
							if index < mappedCount {
								findings = withHostTwinFindings(findings, []RuleFinding{proof})
							} else {
								findings = withRaiseOnlyTwinFindings(findings, []RuleFinding{proof})
							}
						}
					}
				}
			}
		}
		// This is the dd4 reading, kept on every forced route whether or not
		// a source resolves. It is joined after source proofs so a weaker
		// same-family advisory cannot replace a proved source read.
		prior.windowsShellDialect, prior.windowsPowerShellReading, prior.posixReadingTwin = false, nil, false
		findings = withHostTwinFindings(findings, dispatchTrustedAction(parent, prior))
		if unread {
			findings = withUnknownFinding(findings, unknownReasonFinding(
				"POSIX shell source could not be read completely before execution",
				"posix_shell_source_unread", request.EnforcementCapable))
		} else if stdinRead && stdinBodyProved && powerShellPOSIXOnlyStdinPrograms(facts) {
			request.stdinProgramProof.markComplete(request)
		}
		return findings
	}
}

// A Git Bash executable without a written suffix may resolve to .exe on a
// Windows hook host. The source reader must not turn that ordinary program
// into an unread shell script just because the unsuffixed path is absent.
func powerShellPOSIXDirectProgramMissing(path string, windows bool) bool {
	if _, err := os.Stat(path); err == nil {
		return false
	}
	if windows && filepath.Ext(path) == "" {
		if _, err := os.Stat(path + ".exe"); err == nil {
			return false
		}
	}
	return true
}

// A direct program in a Bash -c body needs the Windows source reading only
// when its script exists on this host. Missing POSIX programs may be resolved
// by the agent's shell after the hook returns; selecting the partial
// PowerShell reading for those names would block ordinary Git Bash calls.
func powerShellPOSIXPresentDirectProgram(facts actionfacts.Facts) bool {
	for _, source := range actionfacts.PowerShellPOSIXSources(facts) {
		if !source.DirectProgram || source.PriorWrite || source.Path == "" {
			continue
		}
		path := powerShellPOSIXScriptPath(source.Path, facts.CWD)
		if path == "" {
			continue
		}
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// The Windows stdin marker covers more interpreters than Bash and sh. A
// complete Bash body cannot discharge an unread cmd, PowerShell or wrapped
// shell stage elsewhere in the same call.
func powerShellPOSIXOnlyStdinPrograms(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 || command.PipelineID == 0 ||
			command.Dialect != actionfacts.DialectPowerShell {
			continue
		}
		if !command.ArgvComplete || len(command.Argv) == 0 {
			return false
		}
		program := strings.TrimSuffix(strings.ToLower(command.Executable), ".exe")
		if program == "bash" || program == "sh" {
			continue
		}
		if hookpaths.WindowsStageReadsStdinProgram(command.Argv) {
			return false
		}
	}
	return true
}

// A single-quoted ASCII echo value has the same bytes in PowerShell's
// producer and in the source reader, including doubled literal quotes.
// Every stdin shell in the action must have its own unredirected producer.
func powerShellPOSIXPowerShellEchoStdinProof(facts actionfacts.Facts) bool {
	proved := 0
	for _, sink := range facts.Commands {
		if sink.ParentCommandID != 0 || sink.PipelineID == 0 ||
			sink.Dialect != actionfacts.DialectPowerShell {
			continue
		}
		program := strings.TrimSuffix(strings.ToLower(sink.Executable), ".exe")
		if program != "bash" && program != "sh" {
			continue
		}
		if !sink.ArgvComplete || len(sink.Argv) != 1 || len(sink.Arguments) != 1 ||
			sink.Arguments[0].Quote != actionfacts.QuoteNone || len(sink.Redirects) != 0 {
			return false
		}
		var producer *actionfacts.CommandFact
		for i := range facts.Commands {
			candidate := &facts.Commands[i]
			if candidate.ParentCommandID != sink.ParentCommandID ||
				candidate.PipelineID != sink.PipelineID || candidate.ID == sink.ID {
				continue
			}
			if producer != nil || candidate.ID >= sink.ID {
				return false
			}
			producer = candidate
		}
		if producer == nil || !producer.ArgvComplete || len(producer.Argv) != 2 ||
			len(producer.Arguments) != 2 || len(producer.Redirects) != 0 ||
			strings.HasPrefix(producer.Argv[1], "-") ||
			producer.Arguments[0].Quote != actionfacts.QuoteNone ||
			producer.Arguments[1].Quote != actionfacts.QuoteSingle || producer.Arguments[1].Expands {
			return false
		}
		source := strings.TrimSuffix(strings.ToLower(producer.Executable), ".exe")
		if source != "echo" && source != "write-output" {
			return false
		}
		for i := 0; i < len(producer.Argv[1]); i++ {
			if b := producer.Argv[1][i]; b < 0x20 || b > 0x7e {
				return false
			}
		}
		proved++
	}
	return proved > 0
}

// Only a literal path that the decision host can open can be used as a script
// artifact. On a Windows host, /c and /cygdrive/c are known drive mounts;
// another rooted POSIX spelling must not be joined beneath the working folder.
func powerShellPOSIXScriptPath(operand, cwd string) string {
	if operand == "" || operand == "-" || strings.HasPrefix(operand, "~") ||
		strings.ContainsAny(operand, "$*?[]`") {
		return ""
	}
	mapped := actionfacts.MSYSDrivePath(operand)
	if len(cwd) >= 2 && cwd[1] == ':' && strings.HasPrefix(operand, "/") && mapped == operand {
		return ""
	}
	operand = mapped
	if !filepath.IsAbs(operand) {
		if !filepath.IsAbs(cwd) {
			return ""
		}
		operand = filepath.Join(cwd, operand)
	}
	path := filepath.Clean(operand)
	if !promotedArtifactPathIsLocal(path) {
		return ""
	}
	return path
}
