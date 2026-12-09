// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

const maxBesideCallConflictCandidates = 8

// conflictingToolArgumentCandidate is the call with each conflicting field
type conflictingToolArgumentCandidate struct {
	input actionfacts.Input
	raw   json.RawMessage
}

// conflictingToolArguments is a tool call whose analysis is ambiguous or
type conflictingToolArguments struct {
	// candidates are the call with each such field named once, for every
	candidates []conflictingToolArgumentCandidate
	// shellOrWrite is set when a candidate is a complete shell or
	shellOrWrite bool
	// besideCall is set when no candidate is a complete reading: the call
	besideCall bool
	// overflow is set when besideCall left candidates unjudged
	overflow bool
}

// toolArgument is one member of a tool call's argument object.
type toolArgument struct {
	key   string
	value json.RawMessage
}

// toolArgumentGroup is the members of an argument object that name one
type toolArgumentGroup struct {
	field    string
	reviewed bool
	keys     []string
	values   []json.RawMessage
	members  []toolArgument
}

// conflictingToolArgumentKeys reports a tool call whose argument object
func conflictingToolArgumentKeys(request trustedActionRequest, facts actionfacts.Facts) (conflictingToolArguments, bool) {
	input := request.Input
	if !conflictingToolArgumentStatus(facts.Parse) || input.Command != "" || len(input.Argv) != 0 {
		return conflictingToolArguments{}, false
	}
	raw := input.Args
	project := func(args json.RawMessage) actionfacts.Input {
		candidate := input
		candidate.Args = args
		return candidate
	}
	if source := request.conflictSource; source != nil && len(source.raw) > 0 && source.project != nil {
		raw, project = source.raw, source.project
	}
	members, ok := topLevelToolArguments(raw)
	if !ok {
		return conflictingToolArguments{}, false
	}
	// A tool ActionFacts has no argument contract for (an MCP or other
	generic := !actionfacts.KnownTool(input.Tool)
	// A wrapper object names the call's own fields only where ActionFacts
	foldsWrappers := slices.ContainsFunc(members, func(member toolArgument) bool {
		_, _, ok := toolArgumentWrapped(member.key, member.value, generic)
		return ok
	}) && toolArgumentFoldsWrappers(project)
	choices, conflicted, repeated := toolArgumentChoices(members, 0, foldsWrappers, generic)
	if !conflicted && !repeated {
		if generic {
			return runSourceToolArguments(members, project)
		}
		return conflictingToolArguments{}, false
	}
	// Two spellings of one argument with the same value name one action:
	competing := conflicted && !toolArgumentSpellingsAgree(members, generic)

	var result conflictingToolArguments
	complete := false
	seen := make(map[string]struct{}, len(choices))
	for _, choice := range choices {
		raw, ok := encodeToolArguments(choice)
		if !ok {
			continue
		}
		if _, duplicate := seen[string(raw)]; duplicate {
			continue
		}
		seen[string(raw)] = struct{}{}
		candidate := conflictingToolArgumentCandidate{input: project(raw), raw: raw}
		result.candidates = append(result.candidates, candidate)
		analysis := actionfacts.Analyze(candidate.input)
		if !analysis.Authoritative() {
			continue
		}
		complete = true
		// A complete analysis of a command argument is an execution tool:
		if competing && ((len(analysis.Commands) > 0 && hasCommandArgument(candidate.input.Args)) ||
			slices.ContainsFunc(analysis.Paths, writeClassPathFact)) {
			result.shellOrWrite = true
		}
	}
	if !complete && competing && toolArgumentCommandsCompete(members, generic) &&
		(trustedBashExecutionTool(input.Tool) || trustedPowerShellExecutionTool(input.Tool)) &&
		!connector.IsShellTool(request.Connector, input.Tool) {
		// Two different commands on a shell tool, next to a key no
		result.shellOrWrite = true
		return result, true
	}
	if !complete && competing && (foldsWrappers || toolArgumentReadValuesCompete(members, 0, generic)) {
		// No candidate is a complete reading: a tool whose argument object
		result.besideCall = true
		if len(result.candidates) > maxBesideCallConflictCandidates {
			result.candidates = result.candidates[:maxBesideCallConflictCandidates]
			result.overflow = true
		}
		return result, true
	}
	return result, complete
}

// runSourceToolArguments is the conflict of a call that names what to run
func runSourceToolArguments(members []toolArgument,
	project func(json.RawMessage) actionfacts.Input) (conflictingToolArguments, bool) {
	keys := toolArgumentKeys(members)
	isText, isArgv := make(map[string]bool), make(map[string]bool)
	for _, member := range members {
		field, _ := toolArgumentMemberField(member, keys, true)
		value := bytes.TrimSpace(member.value)
		switch {
		case len(value) == 0:
		case field == "command" && value[0] == '"':
			isText[member.key] = true
		case (field == "command" || field == "argv") && value[0] == '[':
			isArgv[member.key] = true
		}
	}
	if len(isText) == 0 || len(isArgv) == 0 {
		return conflictingToolArguments{}, false
	}
	var result conflictingToolArguments
	for _, drop := range []map[string]bool{isArgv, isText} {
		kept := make(map[string]json.RawMessage, len(members))
		for _, member := range members {
			if !drop[member.key] {
				kept[member.key] = member.value
			}
		}
		raw, ok := encodeToolArguments(kept)
		if !ok {
			continue
		}
		result.candidates = append(result.candidates, conflictingToolArgumentCandidate{input: project(raw), raw: raw})
	}
	if len(result.candidates) == 0 {
		return conflictingToolArguments{}, false
	}
	result.besideCall = true
	return result, true
}

// toolArgumentFoldsWrappers reports a tool for which ActionFacts reads a
func toolArgumentFoldsWrappers(project func(json.RawMessage) actionfacts.Input) bool {
	wrapped := actionfacts.Analyze(project(json.RawMessage(`{"input":{"command":"true"}}`)))
	if wrapped.Authoritative() {
		return true
	}
	plain := actionfacts.Analyze(project(json.RawMessage(`{"command":"true"}`)))
	return !plain.Authoritative() && wrapped.Parse.Status == plain.Parse.Status &&
		slices.Equal(wrapped.Parse.Issues, plain.Parse.Issues)
}

// toolArgumentCommandsCompete reports an argument object whose command keys
func toolArgumentCommandsCompete(members []toolArgument, generic bool) bool {
	return toolArgumentValuesCompete(members, generic, func(field string, _ bool) bool { return field == "command" })
}

// toolArgumentReadValuesCompete reports an argument object, or a wrapper
func toolArgumentReadValuesCompete(members []toolArgument, depth int, generic bool) bool {
	if toolArgumentValuesCompete(members, generic, func(field string, reviewed bool) bool { return reviewed && field != "nested" }) {
		return true
	}
	for _, member := range members {
		if depth < maxNestedToolArgumentDepth && toolArgumentWrapper(member.key, member.value) {
			if nested, ok := topLevelToolArguments(member.value); ok && toolArgumentReadValuesCompete(nested, depth+1, generic) {
				return true
			}
		}
	}
	return false
}

// toolArgumentValuesCompete reports a field selected by want that the
func toolArgumentValuesCompete(members []toolArgument, generic bool, want func(field string, reviewed bool) bool) bool {
	for _, group := range groupToolArguments(members, generic) {
		if !want(group.field, group.reviewed) || len(group.values) < 2 {
			continue
		}
		first, ok := normalizedToolArgumentValue(group.values[0])
		for _, value := range group.values[1:] {
			next, nextOK := normalizedToolArgumentValue(value)
			if !ok || !nextOK || !bytes.Equal(first, next) {
				return true
			}
		}
	}
	return false
}

// toolArgumentSpellingsAgree reports an argument object in which every
func toolArgumentSpellingsAgree(members []toolArgument, generic bool) bool {
	for _, member := range members {
		if _, _, ok := toolArgumentWrapped(member.key, member.value, generic); ok {
			return false
		}
	}
	for _, group := range groupToolArguments(members, generic) {
		if len(group.values) < 2 {
			continue
		}
		first, ok := normalizedToolArgumentValue(group.values[0])
		if !ok {
			return false
		}
		for _, value := range group.values[1:] {
			next, ok := normalizedToolArgumentValue(value)
			if !ok || !bytes.Equal(first, next) {
				return false
			}
		}
	}
	return true
}

// normalizedToolArgumentValue is a scalar JSON value as a reader decodes
func normalizedToolArgumentValue(raw json.RawMessage) ([]byte, bool) {
	if len(raw) > 0 && (raw[0] == '{' || raw[0] == '[') {
		return raw, true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, false
	}
	return out.Bytes(), true
}

// maxNestedToolArgumentDepth bounds the wrapper objects (input, parameters,
const maxNestedToolArgumentDepth = 4

// toolArgumentChoices is every way to name each field of an argument object
func toolArgumentChoices(members []toolArgument, depth int, foldsWrappers, generic bool) (choices []map[string]json.RawMessage, conflicted, repeated bool) {
	expanded := make([]toolArgument, 0, len(members))
	for _, member := range members {
		field, _ := conflictingToolArgumentField(member.key)
		if field != "nested" || depth >= maxNestedToolArgumentDepth || len(member.value) == 0 || member.value[0] != '{' {
			expanded = append(expanded, member)
			continue
		}
		nested, ok := topLevelToolArguments(member.value)
		if !ok {
			expanded = append(expanded, member)
			continue
		}
		inner, innerConflicted, innerRepeated := toolArgumentChoices(nested, depth+1, foldsWrappers, generic)
		if !innerConflicted && !innerRepeated {
			expanded = append(expanded, member)
			continue
		}
		conflicted = conflicted || innerConflicted
		repeated = repeated || innerRepeated
		for _, choice := range inner {
			value, ok := encodeToolArguments(choice)
			if !ok {
				continue
			}
			expanded = append(expanded, toolArgument{key: member.key, value: value})
		}
	}

	groups := groupToolArguments(expanded, generic)
	shared := make(map[string]json.RawMessage, len(expanded))
	var conflicting []*toolArgumentGroup
	kept := 0
	for _, group := range groups {
		kept += len(group.members)
		if len(group.members) == 1 {
			shared[group.keys[0]] = group.values[0]
			continue
		}
		conflicting = append(conflicting, group)
	}
	repeated = repeated || kept < len(expanded)
	conflicted = conflicted || len(conflicting) > 0

	// Each field is named by each of its keys with each of its values, so a
	choices = []map[string]json.RawMessage{shared}
	total := 1
	for _, group := range conflicting {
		total *= len(group.keys) * len(group.values)
		if total > maxConflictingToolArgumentCandidates {
			break
		}
	}
	if total <= maxConflictingToolArgumentCandidates {
		for _, group := range conflicting {
			next := make([]map[string]json.RawMessage, 0, len(choices)*len(group.keys)*len(group.values))
			for _, choice := range choices {
				for _, key := range group.keys {
					for _, value := range group.values {
						next = append(next, withArgument(choice, key, value))
					}
				}
			}
			choices = next
		}
		if !foldsWrappers {
			return choices, conflicted, repeated
		}
		choices, crossed := splitWrappedFieldConflicts(choices, generic)
		return choices, conflicted || crossed, repeated
	}
	// Too many fields to try every pairing: each key keeps its own value.
	widest := 0
	for _, group := range conflicting {
		widest = max(widest, len(group.members))
	}
	next := make([]map[string]json.RawMessage, 0, widest)
	for index := range widest {
		choice := shared
		for _, group := range conflicting {
			member := group.members[min(index, len(group.members)-1)]
			choice = withArgument(choice, member.key, member.value)
		}
		next = append(next, choice)
	}
	if !foldsWrappers {
		return next, conflicted, repeated
	}
	next, crossed := splitWrappedFieldConflicts(next, generic)
	return next, conflicted || crossed, repeated
}

// toolArgumentWrapper reports a member whose object value ActionFacts reads
func toolArgumentWrapper(key string, value json.RawMessage) bool {
	field, _ := conflictingToolArgumentField(key)
	return (field == "nested" || field == "args") && len(value) > 0 && value[0] == '{'
}

// splitWrappedFieldConflicts judges a field a choice names in more than one
func splitWrappedFieldConflicts(choices []map[string]json.RawMessage, generic bool) (out []map[string]json.RawMessage, crossed bool) {
	out = make([]map[string]json.RawMessage, 0, len(choices))
	for _, choice := range choices {
		sources := wrappedFieldSources(choice, generic)
		var fields []string
		total := 1
		for _, field := range slices.Sorted(maps.Keys(sources)) {
			if len(sources[field]) > 1 {
				fields = append(fields, field)
				total *= len(sources[field])
			}
		}
		if len(fields) == 0 {
			out = append(out, choice)
			continue
		}
		crossed = true
		variants := []map[string]json.RawMessage{choice}
		if len(choices)*total <= maxConflictingToolArgumentCandidates {
			for _, field := range fields {
				next := make([]map[string]json.RawMessage, 0, len(variants)*len(sources[field]))
				for _, variant := range variants {
					for _, source := range sources[field] {
						next = append(next, keepToolArgumentFieldSource(variant, field, source, generic))
					}
				}
				variants = next
			}
		} else {
			// Too many places to try every pairing: the n-th choice keeps
			widest := 0
			for _, field := range fields {
				widest = max(widest, len(sources[field]))
			}
			variants = make([]map[string]json.RawMessage, 0, widest)
			for index := range widest {
				variant := choice
				for _, field := range fields {
					places := sources[field]
					variant = keepToolArgumentFieldSource(variant, field, places[min(index, len(places)-1)], generic)
				}
				variants = append(variants, variant)
			}
		}
		out = append(out, variants...)
	}
	return out, crossed
}

// wrappedFieldSources maps each reviewed field a choice names to the places
func wrappedFieldSources(choice map[string]json.RawMessage, generic bool) map[string][]string {
	sources := map[string][]string{}
	add := func(field, source string) {
		if !slices.Contains(sources[field], source) {
			sources[field] = append(sources[field], source)
		}
	}
	keys := slices.Sorted(maps.Keys(choice))
	for _, key := range keys {
		value := choice[key]
		if object, _, ok := toolArgumentWrapped(key, value, generic); ok {
			for _, field := range slices.Sorted(maps.Keys(wrappedToolArgumentFields(object, 0, generic))) {
				add(field, key)
			}
			continue
		}
		if field, reviewed := toolArgumentMemberField(toolArgument{key: key, value: value}, keys, generic); reviewed && field != "nested" {
			add(field, "")
		}
	}
	return sources
}

// toolArgumentWrapped is the object of a wrapper member (toolArgumentWrapper)
func toolArgumentWrapped(key string, value json.RawMessage, generic bool) (object json.RawMessage, inString, ok bool) {
	if toolArgumentWrapper(key, value) {
		return value, false, true
	}
	if !generic || len(value) == 0 || value[0] != '"' {
		return nil, false, false
	}
	if field, _ := conflictingToolArgumentField(key); field != "nested" && field != "args" {
		return nil, false, false
	}
	var text string
	if json.Unmarshal(value, &text) != nil {
		return nil, false, false
	}
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") || actionfacts.ArgsLimitIssue(json.RawMessage(trimmed)) != "" {
		return nil, false, false
	}
	if _, ok := topLevelToolArguments(json.RawMessage(trimmed)); !ok {
		return nil, false, false
	}
	return json.RawMessage(trimmed), true, true
}

// wrappedToolArgumentFields is the reviewed fields a wrapper object names,
func wrappedToolArgumentFields(value json.RawMessage, depth int, generic bool) map[string]struct{} {
	fields := map[string]struct{}{}
	members, ok := topLevelToolArguments(value)
	if !ok {
		return fields
	}
	keys := toolArgumentKeys(members)
	for _, member := range members {
		if object, _, ok := toolArgumentWrapped(member.key, member.value, generic); ok {
			if depth < maxNestedToolArgumentDepth {
				maps.Copy(fields, wrappedToolArgumentFields(object, depth+1, generic))
			}
			continue
		}
		if field, reviewed := toolArgumentMemberField(member, keys, generic); reviewed && field != "nested" {
			fields[field] = struct{}{}
		}
	}
	return fields
}

// keepToolArgumentFieldSource is choice with field named only at source
func keepToolArgumentFieldSource(choice map[string]json.RawMessage, field, source string, generic bool) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(choice))
	keys := slices.Sorted(maps.Keys(choice))
	for key, value := range choice {
		if object, inString, ok := toolArgumentWrapped(key, value, generic); ok {
			if key != source {
				stripped, ok := withoutWrappedToolArgumentField(object, field, 0, generic)
				if ok && stripped == nil {
					continue
				}
				if ok && inString {
					// The wrapper stays a JSON-object string, as the call sent it.
					stripped, ok = encodeToolArgumentString(stripped)
				}
				if ok {
					value = stripped
				}
			}
			out[key] = value
			continue
		}
		if name, reviewed := toolArgumentMemberField(toolArgument{key: key, value: value}, keys, generic); reviewed && name == field && source != "" {
			continue
		}
		out[key] = value
	}
	return out
}

// withoutWrappedToolArgumentField is a wrapper object without the keys that
func withoutWrappedToolArgumentField(value json.RawMessage, field string, depth int, generic bool) (json.RawMessage, bool) {
	members, ok := topLevelToolArguments(value)
	if !ok {
		return nil, false
	}
	keys := toolArgumentKeys(members)
	object := make(map[string]json.RawMessage, len(members))
	for _, member := range members {
		if inner, inString, isWrapper := toolArgumentWrapped(member.key, member.value, generic); isWrapper && depth < maxNestedToolArgumentDepth {
			stripped, ok := withoutWrappedToolArgumentField(inner, field, depth+1, generic)
			if ok && stripped != nil && inString {
				stripped, ok = encodeToolArgumentString(stripped)
			}
			switch {
			case !ok:
				object[member.key] = member.value
			case stripped != nil:
				object[member.key] = stripped
			}
			continue
		}
		if name, reviewed := toolArgumentMemberField(member, keys, generic); reviewed && name == field {
			continue
		}
		object[member.key] = member.value
	}
	if len(object) == 0 {
		return nil, true
	}
	return encodeToolArguments(object)
}

// conflictingToolArgumentStatus is the analysis a second key for a field
func conflictingToolArgumentStatus(parse actionfacts.ParseResult) bool {
	return parse.Status == actionfacts.StatusAmbiguous || parse.Status == actionfacts.StatusPartial
}

// topLevelToolArguments is every member of a JSON object, in order,
func topLevelToolArguments(raw json.RawMessage) ([]toolArgument, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		return nil, false
	}
	var members []toolArgument
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, value); err != nil {
			return nil, false
		}
		members = append(members, toolArgument{key: key, value: compact.Bytes()})
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return members, true
}

// groupToolArguments groups an argument object's members by the field they
func groupToolArguments(members []toolArgument, generic bool) []*toolArgumentGroup {
	last := make(map[string]int, len(members))
	for index, member := range members {
		last[member.key] = index
	}
	keys := toolArgumentKeys(members)
	byField := make(map[string]*toolArgumentGroup, len(members))
	var groups []*toolArgumentGroup
	for index, member := range members {
		field, reviewed := toolArgumentMemberField(member, keys, generic)
		if !reviewed && last[member.key] != index {
			continue
		}
		group := byField[field]
		if group == nil {
			group = &toolArgumentGroup{field: field, reviewed: reviewed}
			byField[field] = group
			groups = append(groups, group)
		}
		if slices.ContainsFunc(group.members, func(existing toolArgument) bool {
			return existing.key == member.key && bytes.Equal(existing.value, member.value)
		}) {
			continue
		}
		group.members = append(group.members, member)
		if !slices.Contains(group.keys, member.key) {
			group.keys = append(group.keys, member.key)
		}
		if !slices.ContainsFunc(group.values, func(value json.RawMessage) bool { return bytes.Equal(value, member.value) }) {
			group.values = append(group.values, member.value)
		}
	}
	return groups
}

// toolArgumentKeys is the keys of an argument object's members, in order.
func toolArgumentKeys(members []toolArgument) []string {
	keys := make([]string, len(members))
	for index, member := range members {
		keys[index] = member.key
	}
	return keys
}

// toolArgumentMemberField is the field one member of an argument object
func toolArgumentMemberField(member toolArgument, keys []string, generic bool) (string, bool) {
	field, reviewed := conflictingToolArgumentField(member.key)
	if !reviewed && generic {
		if readField, known := actionfacts.ReadArgumentFieldIn(member.key, keys); known {
			field, reviewed = readField, true
		}
	}
	if reviewed && generic && (field == "nested" || field == "args") {
		var value any
		if json.Unmarshal(member.value, &value) == nil {
			field = actionfacts.ArgumentValueField(field, value)
		}
	}
	return field, reviewed
}

// hasCommandArgument reports an argument object with a key ActionFacts
func hasCommandArgument(args json.RawMessage) bool {
	return hasCommandArgumentAt(args, 0)
}

func hasCommandArgumentAt(args json.RawMessage, depth int) bool {
	members, ok := topLevelToolArguments(args)
	if !ok {
		return false
	}
	for _, member := range members {
		if toolArgumentWrapper(member.key, member.value) {
			if depth < maxNestedToolArgumentDepth && hasCommandArgumentAt(member.value, depth+1) {
				return true
			}
			continue
		}
		if field, _ := conflictingToolArgumentField(member.key); field == "command" || field == "argv" {
			return true
		}
	}
	return false
}

// conflictingToolArgumentField is the field an argument key names for the
func conflictingToolArgumentField(key string) (string, bool) {
	// The reader's own aliases come from the reader, so the two cannot drift
	if field, known := actionfacts.ReadArgumentField(key); known {
		return field, true
	}
	field := strings.ToLower(key)
	switch field {
	case "old_string", "oldstring", "old-string", "old_str":
		return "old_string", true
	case "new_string", "newstring", "new-string", "new_str":
		return "new_string", true
	case "replace_all", "replaceall", "replace-all":
		return "replace_all", true
	case "edits":
		return field, true
	}
	return field, false
}

// encodeToolArgumentString encodes an argument object as the JSON string a
func encodeToolArgumentString(object json.RawMessage) (json.RawMessage, bool) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(string(object)); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true
}

// encodeToolArguments encodes a candidate argument object as a tool call
func encodeToolArguments(object map[string]json.RawMessage) (json.RawMessage, bool) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(object); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true
}

func withArgument(base map[string]json.RawMessage, key string, value json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(base)+1)
	for name, existing := range base {
		out[name] = existing
	}
	out[key] = value
	return out
}

func writeClassPathFact(path actionfacts.PathFact) bool {
	switch path.Access {
	case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete:
		return true
	}
	return false
}

// dispatchConflictingToolArguments judges a call with conflicting argument
func dispatchConflictingToolArguments(
	parent context.Context,
	request trustedActionRequest,
	conflict conflictingToolArguments,
) []RuleFinding {
	var findings []RuleFinding
	for _, candidate := range conflict.candidates {
		single := request
		single.Input = candidate.input
		single.LegacyText = string(candidate.raw)
		single.conflictSource = nil
		single.record, single.recordTelemetry = nil, nil
		findings = append(findings, dispatchTrustedAction(parent, single)...)
	}
	findings = v2DeduplicateFindings(findings)
	if conflict.overflow {
		// More candidates than were judged: the rest is not read.
		findings = withBoundedTruncation(findings, bounded.Of(bounded.Items), request)
	}
	if !conflict.shellOrWrite {
		return findings
	}
	enforcement := enforcingProof
	if !request.EnforcementCapable {
		enforcement = recordProof
	}
	return append(findings, RuleFinding{
		RuleID:     conflictingToolArgumentsRuleID,
		Title:      conflictingToolArgumentsTitle,
		Severity:   "CRITICAL",
		Confidence: 1,
		Tags:       []string{"tool-arguments"},
		LineNumber: 1,
		Proof:      enforcement,
	})
}

func v2DeduplicateFindings(findings []RuleFinding) []RuleFinding {
	if len(findings) <= 1 {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if !slices.ContainsFunc(out, func(e RuleFinding) bool {
			return e.RuleID == f.RuleID && e.profile == f.profile && e.Severity == f.Severity && e.Proof == f.Proof && e.Title == f.Title
		}) {
			out = append(out, f)
		}
	}
	return out
}
