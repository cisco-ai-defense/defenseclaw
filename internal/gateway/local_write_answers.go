// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// withLocalWriteAnswers adds to the hook client's path answers the answer of
// this gateway's own walk for each file a native file-tool call writes that
// the client did not answer. The per-user hook sends no client evidence at all
// (only the managed hook runs the resolver), so without it the content rules
// of a protected file (the sudoers grant, a PAM entry, the account database)
// judged only the spelling of the call, and a project link to such a file was
// allowed while the direct name was blocked (GAP-0919). The gateway runs as the
// user, so its walk is the client's: the physical file, or, for a directory
// closed to the user, the file the link text leads to. A gateway that cannot
// read the caller's home, or whose action runs elsewhere, adds nothing.
//
// targets are the names the call writes, as written: those of a native
// file-tool call, and, once the shell text is read, those of the apply_patch
// envelope of a shell here-document (actionfacts.NativeCallWriteTargets), so a
// patch header is placed by the same walk as a file-tool name.
func withLocalWriteAnswers(request trustedActionRequest, answers map[string]string, targets []string) map[string]string {
	if request.SkipLocalFilesystemResolution || request.ProtectedHomeHook {
		return answers
	}
	for _, target := range targets {
		// A name that steps up a directory is answered by its raw spelling as
		// well as by the clean one the proofs of older rules read.
		spellings := []string{actionfacts.OperandPath(target, request.Input.CWD)}
		if raw, steps := actionfacts.StepUpSpelling(target, request.Input.CWD); steps && raw != spellings[0] {
			spellings = append(spellings, raw)
		}
		for _, spelling := range spellings {
			if !filepath.IsAbs(spelling) || len(spelling) > hookpaths.MaxWriteTargetPathBytes {
				continue
			}
			if _, answered := request.ResolvedWriteTargets[spelling]; answered {
				continue
			}
			answer := ""
			if physical, ok := request.targetMemo.ResolveWriteTarget(spelling); ok {
				answer = physical
			} else if text, reached := hookpaths.LinkTextWriteTarget(spelling); reached {
				answer = text
			}
			if answer == "" || filepath.Clean(answer) == filepath.Clean(spelling) {
				continue
			}
			if answers == nil {
				answers = map[string]string{}
			}
			answers[spelling] = answer
		}
	}
	return answers
}

// analyzeWithPatchHeaderAnswers reads the call and, when its shell text holds
// the apply_patch envelope of a here-document, places the headers as a
// file-tool name is placed and reads the call again with those answers. The
// proofs formed while the call is read (the sudoers grant) judge a write by the
// physical file the client answers for, so a header that steps up a directory
// after a link must have its answer before they run, not after. The second
// reading happens only when the walk found a file other than the one the name
// spells.
func analyzeWithPatchHeaderAnswers(request *trustedActionRequest) actionfacts.Facts {
	if request.ActionMode && !request.PromptCanBlock &&
		(request.Connector == "opencode" || request.Connector == "copilot") &&
		codeGuardPatchTool(request.Input.Tool) {
		// These action connectors accept patch text with a leading BOM or a
		// complete here-document wrapper. Read the same text in ActionFacts
		// as in the CodeGuard proof. ActionFacts deliberately leaves a bare
		// patch tool generic, so only this connector boundary maps its name.
		normalized := *request
		if strings.EqualFold(normalized.Input.Tool, "patch") {
			normalized.Input.Tool = "apply_patch"
		}
		normalized.Input.Args = connectorPatchArgsForAnalysis(normalized.Input.Args, request.Connector)
		facts := actionfacts.Analyze(normalized.Input)
		if len(facts.Commands) != 0 {
			answered := len(normalized.Input.ClientResolvedTargets)
			normalized.Input.ClientResolvedTargets = withLocalWriteAnswers(
				normalized, normalized.Input.ClientResolvedTargets,
				actionfacts.NativeCallWriteTargets(normalized.Input, facts),
			)
			request.Input.ClientResolvedTargets = normalized.Input.ClientResolvedTargets
			if len(normalized.Input.ClientResolvedTargets) != answered {
				facts = actionfacts.Analyze(normalized.Input)
			}
		}
		facts.Tool = request.Input.Tool
		return facts
	}

	facts := actionfacts.Analyze(request.Input)
	if len(facts.Commands) == 0 {
		return facts
	}
	answered := len(request.Input.ClientResolvedTargets)
	request.Input.ClientResolvedTargets = withLocalWriteAnswers(
		*request, request.Input.ClientResolvedTargets,
		actionfacts.NativeCallWriteTargets(request.Input, facts),
	)
	if len(request.Input.ClientResolvedTargets) == answered {
		return facts
	}
	return actionfacts.Analyze(request.Input)
}

// Only a single exact patch candidate is normalized here. Calls with several
// alternatives keep their ambiguity; the credential sink checks each child
// independently and carries back only an authorized critical block.
func connectorPatchArgsForAnalysis(raw json.RawMessage, connector string) json.RawMessage {
	fields, complete := decodeCodeGuardArgsObject(raw)
	if !complete || len(fields) == 0 {
		return raw
	}
	for _, values := range fields {
		if len(values) != 1 {
			return raw
		}
	}
	key, patch := "", ""
	for _, candidate := range []string{"command", "patch", "patchText", "patch_text", "input"} {
		values := fields[candidate]
		if len(values) == 0 {
			continue
		}
		var value string
		if json.Unmarshal(values[0], &value) == nil && value != "" {
			if key != "" {
				return raw
			}
			key, patch = candidate, value
		}
	}
	if key == "" {
		return raw
	}
	normalized := normalizeConnectorPatchText(patch)
	if connector == "opencode" {
		var accepted bool
		normalized, accepted = openCodePatchTextForActionFacts(normalized)
		if !accepted {
			// The reviewed patch tool rejects this shape. Give ActionFacts no
			// write proof even if its own, different grammar would accept it.
			normalized = ""
		}
	}
	if normalized == patch {
		return raw
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return raw
	}
	fields[key][0] = encoded
	object := make(map[string]json.RawMessage, len(fields))
	for field, values := range fields {
		object[field] = values[0]
	}
	encoded, err = json.Marshal(object)
	if err != nil {
		return raw
	}
	return encoded
}

// OpenCode 2.0.0..2.2.x accepts a few patch spellings that ActionFacts does
// not: one environment ID, an Update's first chunk without @@, and EOF
// markers around chunks. Those markers only guide matching within the same
// file; stripping them preserves the target and every added/removed line.
// Reject the known inverse mismatch: after EOF, a padded next header is not
// a boundary in OpenCode even though ActionFacts would accept it as one.
func openCodePatchTextForActionFacts(text string) (string, bool) {
	lines := strings.Split(text, "\n")
	if len(lines) < 2 || lines[0] != "*** Begin Patch" || lines[len(lines)-1] != "*** End Patch" {
		return text, true // Let the ordinary ActionFacts reader refuse it.
	}
	isHeader := func(line string, inUpdate bool) bool {
		if inUpdate && !strings.HasPrefix(line, "***") {
			return false
		}
		header := strings.TrimSpace(line)
		return strings.HasPrefix(header, "*** Add File: ") ||
			strings.HasPrefix(header, "*** Update File: ") ||
			strings.HasPrefix(header, "*** Delete File: ")
	}
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[0])
	state := ""
	seenHunk, hunkContent, afterEOF := false, false, false
	for index, line := range lines[1 : len(lines)-1] {
		trimmed := strings.TrimSpace(line)
		trimmedEnd := strings.TrimRight(line, " \t")
		if index == 0 && strings.HasPrefix(trimmed, "*** Environment ID:") &&
			strings.TrimSpace(strings.TrimPrefix(trimmed, "*** Environment ID:")) != "" {
			continue
		}
		if state == "update" {
			if afterEOF {
				if trimmedEnd == "" {
					continue
				}
				if trimmedEnd == "@@" || strings.HasPrefix(trimmedEnd, "@@ ") {
					afterEOF, seenHunk, hunkContent = false, true, false
					out = append(out, line)
					continue
				}
				if !isHeader(line, true) {
					return text, false
				}
			}
			if trimmedEnd == "*** End of File" {
				if seenHunk && !hunkContent {
					return text, false
				}
				afterEOF = seenHunk
				continue
			}
			if isHeader(line, true) {
				if !seenHunk || !hunkContent {
					return text, false
				}
				state = ""
			} else if trimmedEnd == "@@" || strings.HasPrefix(trimmedEnd, "@@ ") {
				if seenHunk && !hunkContent {
					return text, false
				}
				seenHunk, hunkContent = true, false
				out = append(out, line)
				continue
			} else if line == "" || strings.HasPrefix(line, "+") ||
				strings.HasPrefix(line, "-") || strings.HasPrefix(line, " ") {
				if !seenHunk {
					out = append(out, "@@")
					seenHunk = true
				}
				hunkContent = true
				out = append(out, line)
				continue
			}
		}
		if isHeader(line, false) {
			switch {
			case strings.HasPrefix(trimmed, "*** Update File: "):
				state = "update"
				seenHunk, hunkContent, afterEOF = false, false, false
			case strings.HasPrefix(trimmed, "*** Add File: "):
				state = "add"
			case strings.HasPrefix(trimmed, "*** Delete File: "):
				state = "delete"
			}
		}
		out = append(out, line)
	}
	if state == "update" && (!seenHunk || !hunkContent) {
		return text, false
	}
	out = append(out, lines[len(lines)-1])
	return strings.Join(out, "\n"), true
}

// clientStepUpAnswers maps the lexical placement of each name a native call
// writes that steps up a directory (a file-tool name or the header of an
// apply_patch here-document) to the files the hook client reports for its raw
// spelling, the file the operating system opens. A clean placement is listed
// only when every name that cleans to it has an answer; one without leaves the
// placement to the checks that read it as unknown.
func clientStepUpAnswers(input actionfacts.Input, facts actionfacts.Facts, cwd string, answers map[string]string) map[string][]string {
	var physical map[string][]string
	unanswered := map[string]bool{}
	// The names a shell command holds in apply_patch envelopes of its own text
	// are read as well: the shell parse projects none of a function body, but
	// the hook client walked each header it holds, and a header that steps up a
	// directory has the answer of its raw spelling there.
	names := actionfacts.NativeCallWriteTargets(input, facts)
	for _, name := range hookpaths.ApplyPatchCommandHeaderNames(input.Command) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, name := range names {
		raw, steps := actionfacts.StepUpSpelling(name, cwd)
		if !steps {
			continue
		}
		clean := filepath.Clean(raw)
		if answer := answers[raw]; filepath.IsAbs(answer) {
			if physical == nil {
				physical = map[string][]string{}
			}
			physical[clean] = append(physical[clean], answer)
		} else {
			unanswered[clean] = true
		}
	}
	for clean := range unanswered {
		delete(physical, clean)
	}
	return physical
}
