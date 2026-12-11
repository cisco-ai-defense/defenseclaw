// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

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
		for _, finding := range v2DispatchTrustedAction(ctx, child) {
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
				for _, finding := range v2DispatchTrustedAction(ctx, child) {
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
	file      connectorPatchFile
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
func trustedPatchComposeSections(files []connectorPatchFile, cwd string) []trustedPatchSectionFile {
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

func withSequenceProvenFindings(findings, sequence []RuleFinding) []RuleFinding {
	for _, proven := range sequence {
		if !proven.contributesToEnforcement() ||
			!proven.proof.authorizes(proven.RuleID) {
			continue
		}
		index := slices.IndexFunc(findings, func(finding RuleFinding) bool {
			return finding.RuleID == proven.RuleID
		})
		if index < 0 {
			findings = append(findings, proven)
		} else {
			findings[index] = withFloorRaiseOnlyOf(proven, findings[index])
		}
	}
	return findings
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
	if connector == "opencode" || connector == "copilot" {
		if parsed, accepted := readConnectorPatch(normalized); accepted {
			normalized = parsed.canonical
		} else {
			// Keep the ordinary reader from granting proof for a different
			// grammar. The dispatch adds the unknown-tier finding.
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

// The pinned OpenCode patch tool executes only patchText. Keep the metadata
// needed for target placement; ignored candidate fields are judged separately
// at the unknown tier by withTrustedConnectorPatchReading.
func pinnedOpenCodePatchArgs(raw json.RawMessage) json.RawMessage {
	fields, complete := decodeCodeGuardArgsObject(raw)
	if !complete || len(fields["patchText"]) != 1 {
		return json.RawMessage(`{}`)
	}
	projected := map[string]json.RawMessage{"patchText": fields["patchText"][0]}
	for key, values := range fields {
		if trustedPatchMetadataField(key) && len(values) == 1 {
			projected[key] = values[0]
		}
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return encoded
}

func v2PrepareConnectorPatchReading(ctx context.Context, request *trustedActionRequest) func([]RuleFinding) []RuleFinding {
	if !request.ActionMode || request.PromptCanBlock ||
		(request.Connector != "opencode" && request.Connector != "copilot") ||
		!codeGuardPatchTool(request.Input.Tool) {
		return nil
	}
	rawArgs, rawLegacy := request.Input.Args, request.LegacyText
	if request.PinnedOpenCodePatch {
		request.Input.Args = pinnedOpenCodePatchArgs(rawArgs)
		request.LegacyText = string(request.Input.Args)
	}
	return func(findings []RuleFinding) []RuleFinding {
		reading := *request
		reading.Input.Args, reading.LegacyText = rawArgs, rawLegacy
		findings = withTrustedConnectorPatchReading(ctx, reading, findings)
		return withTrustedPatchAliasCredentialBlocks(ctx, reading, findings)
	}
}

func v2AnalyzeTrustedActionInput(request trustedActionRequest) actionfacts.Facts {
	input := request.Input
	if codeGuardPatchTool(input.Tool) && (request.Connector == "opencode" || request.Connector == "copilot") {
		if strings.EqualFold(input.Tool, "patch") {
			input.Tool = "apply_patch"
		}
		input.Args = connectorPatchArgsForAnalysis(input.Args, request.Connector)
	}
	f := actionfacts.Analyze(input)
	f.Tool = request.Input.Tool
	return f
}
