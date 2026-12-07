// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/secretshape"
)

func withTrustedPatchAliasCredentialBlocks(ctx context.Context, request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if !request.ActionMode || request.PromptCanBlock ||
		(request.Connector != "opencode" && request.Connector != "copilot") ||
		!codeGuardPatchTool(request.Input.Tool) {
		return findings
	}
	if request.PinnedOpenCodePatch {
		return findings
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(request.Input.Args, &fields) != nil {
		return findings
	}
	aliases := []string{"command", "patch", "patchText", "patch_text", "input"}
	var candidates []string
	for _, key := range aliases {
		var value string
		if json.Unmarshal(fields[key], &value) == nil {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) == 0 {
		return findings
	}
	if len(candidates) == 1 {
		// A non-string alias or an unrelated key also makes the whole
		// ActionFacts call uncertain. The connector may ignore that sibling
		// and execute the one complete patch candidate.
		ambiguous := false
		for key := range fields {
			if key != candidates[0] && !trustedPatchMetadataField(key) {
				ambiguous = true
				break
			}
		}
		if !ambiguous {
			return findings
		}
	}
	for _, key := range candidates {
		args := map[string]json.RawMessage{key: fields[key]}
		for field, value := range fields {
			if trustedPatchMetadataField(field) {
				args[field] = value
			}
		}
		raw, err := json.Marshal(args)
		if err != nil {
			continue
		}
		child := request
		child.Input.Args = raw
		child.Input.Command = ""
		child.Input.Argv = nil
		child.LegacyText = string(raw)
		child.conflictSource = nil
		child.record, child.recordTelemetry = nil, nil
		var proven []RuleFinding
		for _, finding := range dispatchTrustedActionOnce(ctx, child) {
			if trustedActionCredentialLiteralRule(finding) &&
				strings.EqualFold(finding.Severity, "CRITICAL") &&
				finding.contributesToEnforcement() && finding.proof.authorizes(finding.RuleID) {
				proven = append(proven, finding)
			}
		}
		findings = withSequenceProvenFindings(findings, proven)
	}
	return findings
}

// A patch body is read against the grammar accepted by the pinned connector
// versions before a write is proved. If the reader cannot account for the
// whole call, the unknown tier applies to the whole call. For an Update hunk,
// context survives the edit: scan the resulting hunk as one Edit so a key
// whose armor is context and whose body is added is still a credential write.
func withTrustedConnectorPatchReading(ctx context.Context, request trustedActionRequest, findings []RuleFinding) []RuleFinding {
	if !request.ActionMode || request.PromptCanBlock ||
		(request.Connector != "opencode" && request.Connector != "copilot") ||
		!codeGuardPatchTool(request.Input.Tool) {
		return findings
	}
	fields, complete := decodeCodeGuardArgsObject(request.Input.Args)
	if !complete {
		return withUnknownFinding(findings, unknownReasonFinding(
			"Patch write content unread", "patch arguments are not a complete object", request.EnforcementCapable))
	}
	if request.PinnedOpenCodePatch {
		if len(fields["patchText"]) > 1 {
			return withUnknownFinding(findings, unknownReasonFinding(
				"Patch write field unpinned", "duplicate patchText fields", request.EnforcementCapable))
		}
		generation := request.generation
		if generation == nil {
			generation = snapshotRulePackGenerationFor(ctx, request.Connector)
		}
		ignoredCount := 0
		for _, key := range []string{"command", "patch", "patch_text", "input"} {
			for _, raw := range fields[key] {
				ignoredCount++
				if ignoredCount > 16 {
					findings = withUnknownFinding(findings, unknownReasonFinding(
						"Patch write field unpinned", "ignored patch field limit", request.EnforcementCapable))
					continue
				}
				var ignored string
				if json.Unmarshal(raw, &ignored) != nil || ignored == "" {
					continue
				}
				if trustedPatchCriticalLiteral(generation, ignored, request.Input.Tool) {
					findings = withUnknownFinding(findings, unknownReasonFinding(
						"Patch write field unpinned", "pinned tool ignores credential-bearing sibling field", request.EnforcementCapable))
				}
			}
		}
	}
	const maxCredentialPatchChunks = 16
	credentialChunks := 0
	patchCandidates := 0
	for _, key := range []string{"command", "patch", "patchText", "patch_text", "input"} {
		if request.PinnedOpenCodePatch && key != "patchText" {
			continue
		}
		for _, raw := range fields[key] {
			patchCandidates++
			if patchCandidates > 16 {
				findings = withUnknownFinding(findings, unknownReasonFinding(
					"Patch write content unread", "patch candidate limit", request.EnforcementCapable))
				continue
			}
			var text string
			if json.Unmarshal(raw, &text) != nil {
				continue
			}
			if text == "" {
				findings = withUnknownFinding(findings, unknownReasonFinding(
					"Patch write content unread", "empty patch text", request.EnforcementCapable))
				continue
			}
			// JSON decoding replaces a lone UTF-16 surrogate with U+FFFD.
			// JavaScript keeps that surrogate, so seeking decoded lines could
			// select a different hunk than the connector's patch tool.
			if strings.ContainsRune(text, '\uFFFD') {
				findings = withUnknownFinding(findings, unknownReasonFinding(
					"Patch write content unread", "private key patch surrogate cannot be modeled", request.EnforcementCapable))
				continue
			}
			reading, accepted := readConnectorPatch(text)
			if !accepted {
				findings = withUnknownFinding(findings, unknownReasonFinding(
					"Patch write content unread", "patch grammar is unmodeled", request.EnforcementCapable))
				continue
			}
			for _, section := range trustedPatchComposeSections(reading.files, request.Input.CWD) {
				file, old, content := section.file, section.old, section.next
				if file.deleted || trustedActionFixtureTarget(file.path) {
					continue
				}
				if section.reason != "" {
					findings = withUnknownFinding(findings, unknownReasonFinding(
						"Patch write content unread", section.reason, request.EnforcementCapable))
				}
				if content == "" ||
					(!file.armorHint && !trustedPatchValidPrivateKey(content)) {
					continue
				}
				if trustedPatchPrivateKeysOnlyPreservedOrRemoved(old, content) {
					continue
				}
				credentialChunks++
				if credentialChunks > maxCredentialPatchChunks {
					findings = withUnknownFinding(findings, unknownReasonFinding(
						"Patch write content unread", "private key patch chunk limit", request.EnforcementCapable))
					continue
				}
				tool := "Edit"
				fields := map[string]string{"file_path": file.path, "old_string": old, "new_string": content}
				if file.moved || old == "" {
					tool = "Write"
					fields = map[string]string{"file_path": file.path, "content": content}
				}
				args, err := json.Marshal(fields)
				if err != nil {
					continue
				}
				child := request
				child.Input.Tool, child.Input.Args = tool, args
				child.Input.Command, child.Input.Argv = "", nil
				child.LegacyText = string(args)
				child.conflictSource = nil
				child.record, child.recordTelemetry = nil, nil
				proved := false
				for _, finding := range dispatchTrustedActionOnce(ctx, child) {
					if trustedActionCredentialLiteralRule(finding) &&
						strings.EqualFold(finding.Severity, "CRITICAL") &&
						finding.contributesToEnforcement() && finding.proof.authorizes(finding.RuleID) {
						findings = withSequenceProvenFindings(findings, []RuleFinding{finding})
						proved = true
					}
				}
				// An Update can join a partial marker in the hunk to text
				// outside it, even when the hunk contains only additions.
				// A complete block in the readable hunk needs no such guess.
				if !proved && file.existingFile &&
					(file.anchorArmor || trustedPatchUnmatchedArmor(content)) {
					findings = withUnknownFinding(findings, unknownReasonFinding(
						"Patch write content unread", "private key armor context is incomplete", request.EnforcementCapable))
				}
			}
		}
	}
	return findings
}

// A quoted dotenv or source-code assignment can place text before BEGIN and
// after END. Validate the clean file content, not the patch's '+'-prefixed
// lines, before deciding whether it needs a credential write proof.
func trustedPatchValidPrivateKey(content string) bool {
	for from := 0; from < len(content); {
		at := strings.Index(content[from:], "-----BEGIN ")
		if at < 0 {
			return false
		}
		at += from
		if secretshape.ValidPrivateKeyPEMAt(content, at) {
			return true
		}
		from = at + len("-----BEGIN ")
	}
	return false
}

// Remove complete armor pairs, including placeholders that are not valid
// credentials. A remaining BEGIN or END can join bytes outside an Update
// hunk; a complete pair cannot acquire another boundary from that context.
func trustedPatchUnmatchedArmor(content string) bool {
	remainder := alignmentPrivateKeyRe.ReplaceAllStringFunc(content, func(block string) string {
		const begin = "-----BEGIN "
		labelEnd := strings.Index(block[len(begin):], "-----")
		if labelEnd < 0 {
			return block
		}
		label := block[len(begin) : len(begin)+labelEnd]
		if strings.Contains(block, "-----END "+label+"-----") {
			return ""
		}
		return block
	})
	for _, line := range strings.Split(remainder, "\n") {
		if connectorPatchArmorLine(line) {
			return true
		}
	}
	return false
}

type trustedPatchSectionFile struct {
	file      codeGuardPatchFile
	old, next string
	reason    string
}

type trustedPatchKnownSpan struct {
	content string
	known   bool
}

// The pinned patch tool prepares sections in order. A later section reads an
// earlier Add or Update result for the same resolved path. Carry only content
// we can derive from the patch; a failed replacement after key armor is an
// unknown write, not evidence that the key stayed a placeholder.
func trustedPatchComposeSections(files []codeGuardPatchFile, cwd string) []trustedPatchSectionFile {
	if len(files) == 0 {
		return nil
	}
	if len(files) == 1 {
		file := files[0]
		return []trustedPatchSectionFile{{file: file, old: file.oldContent, next: file.content}}
	}
	resolved := make([]trustedPatchSectionFile, len(files))
	for i, file := range files {
		resolved[i] = trustedPatchSectionFile{file: file, old: file.oldContent, next: file.content}
	}
	spans := make(map[string]trustedPatchKnownSpan)
	const maxComposedSections = 64
	const maxComposedBytes = 256 << 10
	work, composedSections := 1<<16, 0
	for i := 0; i < len(resolved); {
		end := i + 1
		for end < len(resolved) && resolved[end].file.section == resolved[i].file.section {
			end++
		}
		first := resolved[i].file
		source := trustedPatchPathKey(first.sourcePath, cwd)
		target := trustedPatchPathKey(first.path, cwd)
		if source == target {
			for j := i; j < end; j++ {
				resolved[j].file.moved = false
			}
		}
		prior, hadPrior := spans[source]
		armor := false
		for j := i; j < end; j++ {
			armor = armor || resolved[j].file.armorHint
		}
		// A path that cannot be fully resolved may alias an earlier path
		// ending in the same name. This includes Windows rooted and
		// drive-relative paths, even when the hook supplies an absolute CWD.
		alias, aliasBudget := false, false
		for path := range spans {
			work--
			if work < 0 {
				aliasBudget = true
				break
			}
			pathVolume, sourceVolume := filepath.VolumeName(path), filepath.VolumeName(source)
			possibleVolume := pathVolume == "" || sourceVolume == "" || strings.EqualFold(pathVolume, sourceVolume)
			unresolvedPair := trustedPatchPathUnresolved(path) && trustedPatchPathUnresolved(source)
			caseOnly := (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && strings.EqualFold(path, source)
			if path != source && possibleVolume && strings.EqualFold(filepath.Base(path), filepath.Base(source)) &&
				(filepath.IsAbs(path) != filepath.IsAbs(source) || filepath.IsLocal(path) != filepath.IsLocal(source) ||
					unresolvedPair || caseOnly) {
				alias = true
				spans[path] = trustedPatchKnownSpan{}
			}
		}
		switch {
		case alias || aliasBudget:
			if aliasBudget {
				resolved[end-1].reason = "private key patch path alias budget"
			} else {
				resolved[end-1].reason = "private key patch path alias unresolved"
			}
			spans[target] = trustedPatchKnownSpan{}
		case first.deleted:
			delete(spans, target)
		case !first.existingFile:
			if armor {
				content := trustedPatchVendorAddContent(resolved[i].next)
				spans[target] = trustedPatchKnownSpan{content: content, known: len(content) <= maxComposedBytes}
			} else {
				delete(spans, target)
			}
		case first.moved && !hadPrior:
			// The destination now contains the source file's unknown bytes,
			// even if an earlier Add made the destination fully known.
			spans[target] = trustedPatchKnownSpan{}
		case hadPrior:
			composedSections++
			budget := composedSections > maxComposedSections || len(prior.content) > maxComposedBytes ||
				end-i > 16 || work <= 0
			var content string
			ok := false
			if !budget && prior.known {
				content, ok = trustedPatchDeriveKnown(prior.content, resolved[i:end], &work)
				budget = work < 0 || len(content) > maxComposedBytes
			}
			if ok {
				resolved[end-1].old, resolved[end-1].next = prior.content, content
				if connectorPatchArmorLine(content) {
					spans[target] = trustedPatchKnownSpan{content: content, known: !budget}
				} else {
					delete(spans, target)
				}
			} else {
				if budget {
					resolved[end-1].reason = "private key patch section budget"
				} else {
					resolved[end-1].reason = "private key patch sections cannot be composed"
				}
				spans[target] = trustedPatchKnownSpan{}
			}
		case armor:
			// Existing file bytes outside this section are unknown. A later
			// section may edit a decoy before this fragment, so it cannot
			// promote a derived key to a proven block.
			spans[target] = trustedPatchKnownSpan{}
		}
		if first.moved && source != target {
			delete(spans, source)
		}
		i = end
	}
	return resolved
}

func trustedPatchPathKey(raw, cwd string) string {
	if raw == "" {
		return ""
	}
	if filepath.IsAbs(cwd) && !filepath.IsAbs(raw) {
		// On Windows, a rooted path without a volume uses the CWD's
		// volume, not the CWD's directory. A drive-relative path retains
		// its uncertainty for the alias check above.
		if (raw[0] == '/' || raw[0] == '\\') && filepath.VolumeName(raw) == "" {
			if volume := filepath.VolumeName(cwd); volume != "" {
				return filepath.Clean(volume + raw)
			}
		}
		if filepath.VolumeName(raw) == "" {
			return filepath.Clean(filepath.Join(cwd, raw))
		}
	}
	return filepath.Clean(raw)
}

func trustedPatchPathUnresolved(path string) bool {
	return !filepath.IsAbs(path) && !filepath.IsLocal(path)
}

func trustedPatchVendorAddContent(content string) string {
	if content == "" || strings.HasSuffix(content, "\n") {
		return content
	}
	return content + "\n"
}

type trustedPatchReplacement struct {
	start, remove int
	insert        []string
}

// Follow the pinned patch derive order on an Add's complete in-memory file:
// seek each chunk against the original lines, then apply replacements from
// the end. The shared work counter makes a long or repetitive patch unknown.
func trustedPatchDeriveKnown(prior string, chunks []trustedPatchSectionFile, work *int) (string, bool) {
	bom := strings.HasPrefix(prior, "\uFEFF")
	prior = strings.TrimPrefix(prior, "\uFEFF")
	lines := strings.Split(prior, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	replacements := make([]trustedPatchReplacement, 0, len(chunks))
	lineIndex := 0
	for _, chunk := range chunks {
		if chunk.file.changeContext != "" {
			at := trustedPatchSeek(lines, []string{chunk.file.changeContext}, lineIndex, false, work)
			if at < 0 {
				return "", false
			}
			lineIndex = at + 1
		}
		oldLines, newLines := chunk.file.oldLines, chunk.file.newLines
		if len(oldLines) == 0 {
			replacements = append(replacements, trustedPatchReplacement{start: len(lines), insert: newLines})
			continue
		}
		at := trustedPatchSeek(lines, oldLines, lineIndex, chunk.file.endOfFile, work)
		if at < 0 && len(oldLines) > 0 && oldLines[len(oldLines)-1] == "" {
			oldLines = oldLines[:len(oldLines)-1]
			if len(newLines) > 0 && newLines[len(newLines)-1] == "" {
				newLines = newLines[:len(newLines)-1]
			}
			at = trustedPatchSeek(lines, oldLines, lineIndex, chunk.file.endOfFile, work)
		}
		if at < 0 {
			return "", false
		}
		replacements = append(replacements, trustedPatchReplacement{start: at, remove: len(oldLines), insert: newLines})
		lineIndex = at + len(oldLines)
	}
	sort.SliceStable(replacements, func(i, j int) bool { return replacements[i].start < replacements[j].start })
	for i := len(replacements) - 1; i >= 0; i-- {
		r := replacements[i]
		if r.start < 0 || r.start+r.remove > len(lines) {
			return "", false
		}
		next := make([]string, 0, len(lines)-r.remove+len(r.insert))
		next = append(next, lines[:r.start]...)
		next = append(next, r.insert...)
		lines = append(next, lines[r.start+r.remove:]...)
	}
	if len(lines) == 0 || lines[len(lines)-1] != "" {
		lines = append(lines, "")
	}
	content := strings.Join(lines, "\n")
	if bom {
		content = "\uFEFF" + content
	}
	return content, true
}

func trustedPatchSeek(lines, pattern []string, start int, eof bool, work *int) int {
	if len(pattern) == 0 || start < 0 || start+len(pattern) > len(lines) {
		return -1
	}
	for mode := 0; mode < 4; mode++ {
		from, to := start, len(lines)-len(pattern)
		if eof {
			from = to
			if from < start {
				return -1
			}
		}
		for at := from; at <= to; at++ {
			if trustedPatchLinesMatch(lines, pattern, at, mode, work) {
				return at
			}
			if *work < 0 || eof {
				break
			}
		}
		if *work < 0 {
			return -1
		}
	}
	return -1
}

var trustedPatchNormalizeReplacer = strings.NewReplacer(
	"‘", "'", "’", "'", "‚", "'", "‛", "'",
	"“", "\"", "”", "\"", "„", "\"", "‟", "\"",
	"‐", "-", "‑", "-", "‒", "-", "–", "-", "—", "-", "―", "-", "−", "-",
	"\u00A0", " ", "\u2002", " ", "\u2003", " ", "\u2004", " ", "\u2005", " ",
	"\u2006", " ", "\u2007", " ", "\u2008", " ", "\u2009", " ", "\u200A", " ",
	"\u202F", " ", "\u205F", " ", "\u3000", " ",
)

func trustedPatchLinesMatch(lines, pattern []string, at, mode int, work *int) bool {
	for i, want := range pattern {
		(*work)--
		if *work < 0 {
			return false
		}
		got := lines[at+i]
		switch mode {
		case 1:
			got, want = connectorPatchTrimEnd(got), connectorPatchTrimEnd(want)
		case 2:
			got, want = connectorPatchTrim(got), connectorPatchTrim(want)
		case 3:
			got = trustedPatchNormalizeReplacer.Replace(connectorPatchTrim(got))
			want = trustedPatchNormalizeReplacer.Replace(connectorPatchTrim(want))
		}
		if got != want {
			return false
		}
	}
	return true
}

// An Update may keep one key and add or rotate another in the same hunk.
// Compare every block, including its multiplicity, before skipping a nested
// credential write proof. An unmatched armor line still needs the unknown
// tier because the hunk may not contain enough context to reconstruct a key.
func trustedPatchPrivateKeysOnlyPreservedOrRemoved(before, after string) bool {
	prior := alignmentPrivateKeyRe.FindAllString(before, -1)
	if len(prior) == 0 {
		return false
	}
	counts := make(map[string]int, len(prior))
	for _, block := range prior {
		counts[block]++
	}
	for _, block := range alignmentPrivateKeyRe.FindAllString(after, -1) {
		if !strings.Contains(block, "-----END ") || counts[block] == 0 {
			return false
		}
		counts[block]--
	}
	remainder := alignmentPrivateKeyRe.ReplaceAllString(after, "")
	for _, line := range strings.Split(remainder, "\n") {
		if connectorPatchArmorLine(line) {
			return false
		}
	}
	return true
}

func trustedPatchCriticalLiteral(generation *compiledRulePackCategories, text, tool string) bool {
	critical := func(content string) bool {
		for _, hit := range scanRuleGeneration(generation, content, tool, ruleScanOptions{}) {
			if trustedActionCredentialLiteralRule(hit) && strings.EqualFold(hit.Severity, "CRITICAL") {
				return true
			}
		}
		return false
	}
	if critical(text) {
		return true
	}
	if reading, accepted := readConnectorPatch(text); accepted {
		for _, section := range trustedPatchComposeSections(reading.files, "") {
			if !section.file.deleted && !trustedActionFixtureTarget(section.file.path) &&
				(section.reason != "" || critical(section.next)) {
				return true
			}
		}
	}
	return false
}

func trustedPatchMetadataField(key string) bool {
	switch strings.ToLower(key) {
	case "cwd", "workdir", "work_dir", "work-dir", "workingdirectory", "working_directory", "working-directory":
		return true
	default:
		return false
	}
}

// A credential literal in a tool call is one of two things. It is data the
// action only looks at (a grep, a read, a pattern in a search) or it is data
// the action hands on: written into a file, stored in a memory entity or a
// database row, set in a command's environment. The first is audit
// telemetry. The second is a live credential leaving the model's context for
// a place that keeps it, so it is ordinarily an alert. An action-mode write
// of a CRITICAL literal on a connector whose prompt cannot be refused is
// enforced at the tool boundary. Proven egress is handled separately by
// trustedActionContentFindingHasRiskPair.

// trustedActionCredentialLiteralRule reports a finding that is a credential
// value written out in the call, as opposed to a rule about intent or a
// path.
func trustedActionCredentialLiteralRule(finding RuleFinding) bool {
	return strings.HasPrefix(finding.RuleID, "SEC-") &&
		hasTag(finding.Tags, "credential") &&
		!hasTag(finding.Tags, "intent")
}

// trustedActionPersistsCredentialLiteral reports whether the action hands the
// literals in its arguments to a file, a store or a process, and does not
// merely look at them. sendDestination marks the routing values of a message
// call: they are where its text is sent, so they are a send tool's arguments
// whatever the tool is named (GAP-0651).
func trustedActionPersistsCredentialLiteral(facts actionfacts.Facts, sendDestination bool, connector string) bool {
	tool := strings.ToLower(strings.TrimSpace(facts.Tool))
	switch {
	case trustedActionConnectorFileWriteTool(tool, connector):
		// A write whose every target is a test, fixture or example file keeps
		// sample credentials by design.
		wrote := false
		for _, candidate := range facts.Paths {
			if candidate.Access != actionfacts.PathAccessWrite &&
				candidate.Access != actionfacts.PathAccessAppend {
				continue
			}
			wrote = true
			if !trustedActionFixtureTarget(semanticPathValue(candidate)) {
				return true
			}
		}
		return !wrote
	case strings.HasPrefix(tool, "mcp__") || strings.HasPrefix(tool, "mcp."):
		return trustedActionMutatingToolName(tool) && !trustedActionCredentialStoreTool(tool)
	case sendDestination || trustedActionSendToolName(tool):
		// A send tool hands its message to someone else.
		return !trustedActionCredentialStoreTool(tool)
	}
	return trustedActionShellPersistsLiteral(facts)
}

func trustedActionConnectorFileWriteTool(tool, connector string) bool {
	return isWriteToolName(tool) || connector == "copilot" && tool == "create"
}

// trustedActionWritesCredentialRule checks new file content and credential
// values absent from paired old edit text. A removal or a formatting change
// around the same value cannot turn an alert into a block. The shell path
// has its own command-local write proof.
func trustedActionWritesCredentialRule(input actionfacts.Input, facts actionfacts.Facts, generation *compiledRulePackCategories, ruleID, connector string) bool {
	if trustedActionShellPersistsCredentialRule(facts, generation, ruleID) {
		return true
	}
	if !trustedActionConnectorFileWriteTool(strings.ToLower(strings.TrimSpace(facts.Tool)), connector) {
		return false
	}
	var fields map[string]any
	if err := json.Unmarshal(input.Args, &fields); err != nil || fields == nil {
		return false
	}
	for _, content := range trustedActionNewFileText(fields) {
		for _, matched := range scanRuleGeneration(generation, content.next, input.Tool, ruleScanOptions{
			onlyRuleIDs: map[string]struct{}{ruleID: {}},
		}) {
			if matched.RuleID == ruleID && trustedActionCredentialLiteralRule(matched) &&
				trustedActionNewCredentialValue(generation, ruleID, content.old, content.next) {
				return true
			}
		}
	}
	if edits, ok := fields["edits"].([]any); ok {
		var nested []trustedActionFileText
		target := trustedActionFileTextPath(fields)
		for _, edit := range edits {
			if item, ok := edit.(map[string]any); ok {
				// A per-item path in MultiEdit is metadata; the call's path
				// is the target of every edit.
				nested = append(nested, trustedActionNewFileTextAtPath(item, target)...)
			}
		}
		if trustedActionSequentialCredentialWrite(nested, generation, ruleID, input.Tool) {
			return true
		}
	}
	if codeGuardPatchTool(input.Tool) {
		// These keys are alternative tool payloads, not one ordered patch.
		// A removal in one field cannot credit a write in another field.
		// The only caller that can promote this proof is OpenCode or Copilot;
		// their connector patch reader is the one permitted to establish it.
		for _, key := range []string{"command", "patch", "patchText", "patch_text", "input"} {
			if patch, ok := fields[key].(string); ok {
				if reading, accepted := readConnectorPatch(patch); accepted {
					var patches []trustedActionFileText
					for _, section := range trustedPatchComposeSections(reading.files, input.CWD) {
						file := section.file
						if file.deleted || trustedActionFixtureTarget(file.path) {
							continue
						}
						if section.reason != "" {
							continue
						}
						old := section.old
						if file.moved {
							old = ""
						}
						patches = append(patches, trustedActionFileText{path: file.path, old: old, next: section.next})
					}
					if trustedActionSequentialCredentialWrite(patches, generation, ruleID, input.Tool) {
						return true
					}
				}
			}
		}
	}
	return false
}

type trustedActionFileText struct {
	path string
	old  string
	next string
}

func trustedActionNewFileText(fields map[string]any) []trustedActionFileText {
	return trustedActionNewFileTextAtPath(fields, trustedActionFileTextPath(fields))
}

func trustedActionFileTextPath(fields map[string]any) string {
	for _, key := range []string{"filePath", "file_path", "path"} {
		if value, ok := fields[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

func trustedActionNewFileTextAtPath(fields map[string]any, target string) []trustedActionFileText {
	var content []trustedActionFileText
	for _, key := range []string{"content", "file_text"} {
		if text, ok := fields[key].(string); ok {
			content = append(content, trustedActionFileText{path: target, next: text})
		}
	}
	for _, pair := range [...]struct{ newKey, oldKey string }{
		{"newString", "oldString"}, {"new_string", "old_string"},
		{"newText", "oldText"}, {"new_str", "old_str"},
	} {
		text, ok := fields[pair.newKey].(string)
		if !ok {
			continue
		}
		old, _ := fields[pair.oldKey].(string)
		content = append(content, trustedActionFileText{path: target, old: old, next: text})
	}
	return content
}

// Earlier edits can persist when a later patch section fails. Keep a running
// count of values removed from each target, and block at the first prefix
// that adds more copies than the preceding removals can account for. Each
// input segment is scanned once, keeping cost linear in the tool body size.
func trustedActionSequentialCredentialWrite(edits []trustedActionFileText, generation *compiledRulePackCategories, ruleID, tool string) bool {
	_, rule, mapped := trustedActionCatalogRule(generation, ruleID)
	available := make(map[string]map[string]int)
	for _, edit := range edits {
		if trustedActionFixtureTarget(edit.path) {
			continue
		}
		balance := available[edit.path]
		if edit.path == "" || balance == nil {
			balance = make(map[string]int)
			if edit.path != "" {
				available[edit.path] = balance
			}
		}
		if mapped && rule.Pattern != nil {
			for _, value := range trustedActionCredentialValues(*rule, edit.old) {
				balance[value]++
			}
			newValues := trustedActionCredentialValues(*rule, edit.next)
			for _, value := range newValues {
				if balance[value] == 0 {
					return true
				}
				balance[value]--
			}
			if len(newValues) > 0 {
				continue
			}
		}
		for _, matched := range scanRuleGeneration(generation, edit.next, tool, ruleScanOptions{
			onlyRuleIDs: map[string]struct{}{ruleID: {}},
		}) {
			if matched.RuleID == ruleID && trustedActionCredentialLiteralRule(matched) {
				return true // a normalized match has no raw value to compare
			}
		}
	}
	return false
}

// trustedActionNewCredentialValue compares every accepted match of this rule
// in an edit's new text with its paired old text. A matching value that was
// already there remains advisory; an additional copy or a changed value is a
// new write. If the active rule cannot be mapped to a raw match (for example
// a normalized match), keep the block rather than lose a proven write.
func trustedActionNewCredentialValue(generation *compiledRulePackCategories, ruleID, old, next string) bool {
	if old == "" {
		return true
	}
	_, rule, ok := trustedActionCatalogRule(generation, ruleID)
	if !ok || rule.Pattern == nil {
		return true
	}
	remaining := make(map[string]int)
	for _, value := range trustedActionCredentialValues(*rule, old) {
		remaining[value]++
	}
	newValues := trustedActionCredentialValues(*rule, next)
	if len(newValues) == 0 {
		return true
	}
	for _, value := range newValues {
		if remaining[value] == 0 {
			return true
		}
		remaining[value]--
	}
	return false
}

func trustedActionCredentialValues(rule PatternRule, text string) []string {
	var values []string
	for _, loc := range rule.Pattern.FindAllStringIndex(text, -1) {
		match := text[loc[0]:loc[1]]
		if !acceptedPatternRuleMatchAt(rule, text, match, loc[0], loc[1]) {
			continue
		}
		value := match
		switch rule.ID {
		case "SEC-AWS-SECRET", "SEC-CONNSTR":
			if candidate := credentialCandidate(rule.ID, match); candidate != "" {
				value = candidate
			}
		case "SEC-PRIVKEY":
			if block := alignmentPrivateKeyRe.FindString(text[loc[0]:]); strings.HasPrefix(block, match) && strings.Contains(block, "-----END ") {
				value = block
			}
		}
		values = append(values, value)
	}
	return values
}

// trustedActionMutatingToolName reports an MCP tool whose name says it
// writes, stores or runs something. A tool whose name carries no such verb
// (read_query, list_directory, search_nodes, get_secret) is read-only here.
func trustedActionMutatingToolName(tool string) bool {
	for _, word := range toolLeafWords(tool) {
		switch word {
		case "write", "create", "add", "insert", "update", "set", "put", "store", "save", "append",
			"upsert", "post", "send", "publish", "execute", "exec", "run", "push", "commit", "upload",
			"patch", "edit", "replace", "remember", "memorize", "record", "note":
			return true
		case "read", "get", "list", "search", "find", "fetch", "view", "describe", "show", "query",
			"select", "open", "stat", "check", "lookup", "browse":
			return false
		}
	}
	return false
}

// trustedActionShellPrinters are programs that print their operands or their
// input unchanged.
var trustedActionShellPrinters = map[string]bool{
	"echo": true, "printf": true, "cat": true, "print": true, "write-output": true, "write-host": true,
	"out-string": true, "type": true, "tee": true,
}

// trustedActionShellFileWriters are programs whose job is to put their input
// or an operand into a file.
var trustedActionShellFileWriters = map[string]bool{
	"tee": true, "set-content": true, "add-content": true, "out-file": true, "sc": true, "ac": true,
}

// trustedActionShellPersistsLiteral reports an authoritative shell action that
// writes into a file: a standard-output redirect, or a program that writes
// its operand (tee, Set-Content). Using a credential (an Authorization
// header, a connection string, an environment variable for a build) is not
// persisting it; where it goes then is the egress proof's call
// (trustedActionContentFindingHasRiskPair). The target must not be a test,
// fixture or example file, or a discard device.
func trustedActionShellPersistsLiteral(facts actionfacts.Facts) bool {
	return trustedActionShellPersistsRule(facts, nil, "")
}

// The block case requires the credential rule on the command that writes,
// or on the producer of the same pipeline. A separate export before an
// unrelated redirect is still visible as an alert, never a write block.
func trustedActionShellPersistsCredentialRule(facts actionfacts.Facts, generation *compiledRulePackCategories, ruleID string) bool {
	return trustedActionShellPersistsRule(facts, generation, ruleID)
}

func trustedActionShellPersistsRule(facts actionfacts.Facts, generation *compiledRulePackCategories, ruleID string) bool {
	if !facts.Authoritative() {
		return false
	}
	switch facts.Parse.Dialect {
	case actionfacts.DialectPOSIX, actionfacts.DialectPowerShell,
		actionfacts.DialectCMD, actionfacts.DialectMixed:
	default:
		// A structured tool (Read, Grep, Glob, a fetch) is not shell text.
		return false
	}
	writable := func(target string) bool {
		return target != "" && !trustedActionDiscardTarget(target, facts.Parse.Dialect) && !trustedActionFixtureTarget(target)
	}
	commandHasRule := func(command actionfacts.CommandFact) bool {
		if generation == nil {
			return true
		}
		parts := make([]string, 0, len(command.Arguments)+1)
		for _, argument := range command.Arguments {
			parts = append(parts, argument.Value)
		}
		parts = append(parts, command.LiteralStdin)
		for _, finding := range scanRuleGeneration(generation, strings.Join(parts, "\n"), facts.Tool,
			ruleScanOptions{onlyRuleIDs: map[string]struct{}{ruleID: {}}}) {
			if finding.RuleID == ruleID && trustedActionCredentialLiteralRule(finding) {
				return true
			}
		}
		return false
	}
	pipelineHasRule := map[int64]bool{}
	if generation != nil {
		for _, command := range facts.Commands {
			if command.PipelineID != 0 && trustedActionExecutingCommand(facts, command.ID) &&
				trustedActionShellLiteralProducer(command) && commandHasRule(command) {
				pipelineHasRule[command.PipelineID] = true
			}
		}
	}
	for _, command := range facts.Commands {
		if !trustedActionExecutingCommand(facts, command.ID) {
			continue
		}
		ownsRule := generation == nil || commandHasRule(command) ||
			(command.PipelineID != 0 && pipelineHasRule[command.PipelineID])
		if !ownsRule {
			continue
		}
		program := strings.ToLower(path.Base(strings.ReplaceAll(command.Program, `\`, "/")))
		// A redirect files what the program prints. That is the literal only
		// for a program that prints its operands or its input: curl > out
		// files the response, not the key in its URL.
		printsLiteral := trustedActionShellPrinters[program] || command.LiteralStdin != ""
		for _, redirect := range command.Redirects {
			// Only standard output carries what a program prints; 2> gets none
			// of it.
			if printsLiteral && redirect.FD == 1 &&
				(redirect.Access == actionfacts.PathAccessWrite ||
					redirect.Access == actionfacts.PathAccessAppend) && writable(redirect.Target) {
				return true
			}
		}
		if !trustedActionShellFileWriters[program] {
			continue
		}
		for _, argument := range command.Arguments {
			if !strings.HasPrefix(argument.Value, "-") && writable(argument.Value) {
				return true
			}
		}
	}
	return false
}

// A pipeline carries a literal to a later file writer only when its producer
// prints that literal. A key in curl's header, for example, is not in the
// response bytes that a later tee writes.
func trustedActionShellLiteralProducer(command actionfacts.CommandFact) bool {
	if command.LiteralStdin != "" {
		return true
	}
	program := strings.ToLower(path.Base(strings.ReplaceAll(command.Program, `\`, "/")))
	switch program {
	case "echo", "printf", "print", "write-output", "write-host":
		return true
	}
	return false
}

func trustedActionDiscardTarget(target string, dialect actionfacts.Dialect) bool {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "&1", "&2":
		return true
	case "nul":
		return dialect == actionfacts.DialectCMD || dialect == actionfacts.DialectPowerShell
	case "$null":
		return dialect == actionfacts.DialectPowerShell
	}
	return false
}

// trustedActionFixtureDirs are directory names that hold test code and its
// sample data.
var trustedActionFixtureDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "fixtures": true,
	"fixture": true, "testdata": true, "mocks": true, "__mocks__": true, "examples": true,
	"example": true, "samples": true, "sample": true, "testing": true, "e2e": true, "cypress": true,
}

// trustedActionFixtureTarget reports a path that holds test code or its
// sample data, where a credential-shaped value is a sample by design. The
// match is on whole path segments and on the shape of the file name
// (test_x.py, x_test.go, x.test.js, x.spec.ts, conftest.py), never on a
// substring of a name: latest_creds.env, resample.py and
// ~/.aws/credentials_template are not test files. A template or an example
// file is not exempt: a placeholder or a reference in it never raises a
// finding, so a credential literal in one is a real one.
func trustedActionFixtureTarget(p string) bool {
	p = path.Clean(strings.ToLower(strings.ReplaceAll(p, `\`, "/")))
	segments := strings.Split(p, "/")
	for _, segment := range segments[:len(segments)-1] {
		if trustedActionFixtureDirs[segment] {
			return true
		}
	}
	base := segments[len(segments)-1]
	stem := base
	if dot := strings.LastIndexByte(base, '.'); dot > 0 {
		stem = base[:dot]
	}
	switch {
	case base == "conftest.py":
		return true
	case strings.HasPrefix(base, "test_") && strings.Contains(base, "."):
		return true
	case strings.HasSuffix(stem, "_test"), strings.HasSuffix(stem, ".test"), strings.HasSuffix(stem, ".spec"):
		return true
	}
	return false
}

// trustedActionCredentialStoreTool reports a tool whose job is to keep a
// credential: save_password, store_credential, vault.write, keychain set.
// Handing it a credential is the use it is for.
func trustedActionCredentialStoreTool(tool string) bool {
	leaf := tool
	if i := strings.LastIndex(leaf, "__"); i >= 0 {
		leaf = leaf[i+2:]
	} else if i := strings.LastIndexByte(leaf, '.'); i >= 0 {
		leaf = leaf[i+1:]
	}
	server := strings.TrimPrefix(tool, "mcp__")
	if i := strings.Index(server, "__"); i >= 0 {
		server = server[:i]
	}
	for _, name := range []string{leaf, server} {
		for _, word := range strings.FieldsFunc(name, func(r rune) bool {
			return r == '_' || r == '-' || r == '.' || r == ' '
		}) {
			switch word {
			case "password", "passwords", "credential", "credentials", "vault", "keychain", "keyring",
				"secretsmanager", "1password", "bitwarden", "lastpass", "keepass":
				return true
			}
		}
	}
	return false
}
