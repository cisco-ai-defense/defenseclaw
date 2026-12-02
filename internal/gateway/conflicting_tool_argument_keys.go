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

const (
	// conflictingToolArgumentsRuleID is the conservative finding of a shell
	// or file-write tool call whose arguments name one field more than once.
	conflictingToolArgumentsRuleID = "TOOL-ARGS-CONFLICT"
	conflictingToolArgumentsTitle  = "Conflicting tool arguments: more than one key names the same argument, so the call cannot be verified"
	// maxConflictingToolArgumentCandidates bounds the single-key calls one
	// call is judged as.
	maxConflictingToolArgumentCandidates = 16
	// maxBesideCallConflictCandidates bounds the candidates judged beside
	// the call's own reading (conflictingToolArguments.besideCall); past it
	// the call is floored at the unknown tier, as on the MCP bridge
	// (substrate-1:GAP-1105).
	maxBesideCallConflictCandidates = 8
)

// conflictingToolArgumentSource is the argument object of a tool call as
// the call carried it, before a connector projection took arguments out of
// it (agentHookTrustedActionArgs, connector.TrustedShellArgs), and that
// projection. The conflict check reads this object, so a second key for an
// argument the projection takes out still names the same field, and every
// candidate is projected the same way before it is judged (GAP-0678).
type conflictingToolArgumentSource struct {
	raw     json.RawMessage
	project func(json.RawMessage) actionfacts.Input
}

// conflictingToolArgumentCandidate is the call with each conflicting field
// named once: raw as the tool call would carry it, input as the trusted
// action parser reads it.
type conflictingToolArgumentCandidate struct {
	input actionfacts.Input
	raw   json.RawMessage
}

// conflictingToolArguments is a tool call whose analysis is ambiguous or
// partial because more than one of its argument keys names the same field
// (GAP-0678).
type conflictingToolArguments struct {
	// candidates are the call with each such field named once, for every
	// key and value it was given.
	candidates []conflictingToolArgumentCandidate
	// shellOrWrite is set when a candidate is a complete shell or
	// file-write call.
	shellOrWrite bool
	// besideCall is set when no candidate is a complete reading: the call
	// is judged as it reads too, and the candidates only add to that.
	besideCall bool
	// overflow is set when besideCall left candidates unjudged
	// (maxBesideCallConflictCandidates).
	overflow bool
}

// toolArgument is one member of a tool call's argument object.
type toolArgument struct {
	key   string
	value json.RawMessage
}

// toolArgumentGroup is the members of an argument object that name one
// field: its distinct keys, its distinct values, and its distinct members.
type toolArgumentGroup struct {
	field    string
	reviewed bool
	keys     []string
	values   []json.RawMessage
	members  []toolArgument
}

// conflictingToolArgumentKeys reports a tool call whose argument object
// names one field more than once: keys equal but for letter case (command
// and Command, workdir and Workdir), two keys ActionFacts reads as the same
// field (command and cmd or script, file_path and path, cwd and workdir), or
// a reviewed key repeated with another value ({"command":"a","command":"b"};
// a JSON decoder keeps one of them, and which one depends on the runtime).
// ActionFacts folds those keys onto one field (ambiguous: conflicting
// sources or a duplicate JSON key) or, in a closed argument contract, reads
// the second key as an unknown one (partial). Such a call cannot be
// verified. The object is read as the tool call carried it, before a
// connector projection (request.conflictSource).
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
	// generic tool) is read by value as well: an envelope string is a command
	// text and an envelope array an argv, as the reader reads them
	// (actionfacts.ArgumentValueField, rel-1-0-10:GAP-2336).
	generic := !actionfacts.KnownTool(input.Tool)
	// A wrapper object names the call's own fields only where ActionFacts
	// reads it so for this tool; a closed shell contract reads it as an
	// unknown key.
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
	// each candidate is still judged, but the call is no conflict (GAP-0696).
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
		// ActionFacts reads command text only for one. Only keys or values
		// that disagree leave the call unverifiable; a key repeated with
		// the value it already has, or an unreviewed key given twice, is
		// judged as the one call it is.
		if competing && ((len(analysis.Commands) > 0 && hasCommandArgument(candidate.input.Args)) ||
			slices.ContainsFunc(analysis.Paths, writeClassPathFact)) {
			result.shellOrWrite = true
		}
	}
	if !complete && competing && toolArgumentCommandsCompete(members, generic) &&
		(trustedBashExecutionTool(input.Tool) || trustedPowerShellExecutionTool(input.Tool)) &&
		!connector.IsShellTool(request.Connector, input.Tool) {
		// Two different commands on a shell tool, next to a key no
		// candidate's contract knows: no candidate is complete, but there
		// is still no one command to verify. A connector's own shell tool
		// takes TOOL-ARGS-UNVERIFIED for it (inspectSandboxShellToolPolicyCtx);
		// any other shell tool name was judged detection-only
		// (rel-1-0-6:GAP-0132). Each candidate is still judged.
		result.shellOrWrite = true
		return result, true
	}
	if !complete && competing && (foldsWrappers || toolArgumentReadValuesCompete(members, 0, generic)) {
		// No candidate is a complete reading: a tool whose argument object
		// ActionFacts does not review (an MCP tool) reads its command keys
		// as partial. The call's own reading then reads one value of a
		// field, the first key in order, and the others went unread, so
		// {"command":"x","script":CMD} was allowed where {"script":CMD}
		// alone is denied (substrate-1:GAP-1105). Each candidate is judged
		// beside the call's own reading, so a value under either key gets
		// the verdict it gets alone, and the call keeps its own findings.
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
// twice, as a command text and as an argv ({"command": TEXT, "args": [...]}
// or "argv": [...]), on a tool whose arguments ActionFacts does not review
// (an MCP or other generic tool). A string "args" names the command field
// itself, so that call is an ordinary conflict of one field. ActionFacts reads the argv and never
// the command text beside it (conflicting sources), so the text a server may
// run had no reading at all: {"command": X} was denied and {"command": X,
// "args": ["true"]} allowed, on the hook routes and the callout alike; only
// the bridge's own field grouping refused it (rel-1-0-10:GAP-2336). Each
// source is judged alone, beside the call's own reading, so each gets the
// verdict it gets alone and the call keeps its own findings. The connector's
// shell tools and the tools ActionFacts has a contract for keep their own
// reading.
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
// wrapper object's fields (input, parameters, request) as the call's own:
// the wrapped command reads as a complete call, or as the plain command
// does. A closed shell contract reads the wrapper as an unknown key; a tool
// whose arguments ActionFacts does not review (an MCP tool) reads both as
// partial, and folds the wrapper all the same (substrate-1:GAP-1105).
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
// (command, cmd, script, ...) hold more than one command, compared as
// toolArgumentSpellingsAgree compares values.
func toolArgumentCommandsCompete(members []toolArgument, generic bool) bool {
	return toolArgumentValuesCompete(members, generic, func(field string, _ bool) bool { return field == "command" })
}

// toolArgumentReadValuesCompete reports an argument object, or a wrapper
// object in it, that names a field ActionFacts reads with more than one
// value. An unreviewed key given in two letter cases is not read as one.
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
// members name with more than one value, compared as
// toolArgumentSpellingsAgree compares values.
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
// field named by more than one key is named with one value, compared as
// the JSON value it decodes to (command and cmd, command and Command, cwd
// and workdir, all with the same value). Whichever spelling a reader takes,
// the call is the same action, so it is judged as that call and not as a
// conflict (GAP-0696). A wrapper object (input, parameters, request, an
// args object) is never read so: its fields can cross the object's own,
// and that stays a conflict.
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
// it, encoded one way (string escapes). An object or array keeps its
// compact form: a repeated key inside it must not fold two values into one.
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
// request) inside one another that the conflict check expands.
const maxNestedToolArgumentDepth = 4

// toolArgumentChoices is every way to name each field of an argument object
// once: each key of a field with each of its values. A wrapper object
// ActionFacts reads the fields of (input, parameters, request) is expanded
// the same way, so a field named twice inside it is judged as each of its
// candidates too. conflicted reports a field that more than one key or
// value names; repeated reports a member the object (or a wrapper in it)
// gives more than once, which ActionFacts reads as a duplicate JSON key. A
// field named both by the object's own keys and inside a wrapper in it, or
// in two wrappers, is a conflict too (splitWrappedFieldConflicts) when
// foldsWrappers says ActionFacts reads wrappers as the call's own fields.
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
	// value is judged under the key the reviewed contract reads.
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
// the fields of as the call's own (input, parameters, request, or an args
// object).
func toolArgumentWrapper(key string, value json.RawMessage) bool {
	field, _ := conflictingToolArgumentField(key)
	return (field == "nested" || field == "args") && len(value) > 0 && value[0] == '{'
}

// splitWrappedFieldConflicts judges a field a choice names in more than one
// place, with its own keys and inside a wrapper object
// ({"command":a,"input":{"command":b}}) or in two wrappers, which ActionFacts
// folds onto one field, as each of them: one choice per place, with the
// field taken out everywhere else. crossed reports such a field.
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
			// each field's n-th place.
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
// that name it: "" for its own keys, else each wrapper key whose object (or
// a wrapper inside it) names it. Fields are named as toolArgumentMemberField
// names them, so for a generic tool a code body and an envelope string are
// command sources across wrappers too (rel-1-0-10:GAP-2336).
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
// and whether the member holds it as a JSON-object string: for a generic
// tool an envelope string that is a JSON object is a wrapper as well, as the
// reader opens it (extractJSONValue).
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
// directly or in the wrappers inside it.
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
// (wrappedFieldSources): taken out of the choice's own keys unless source
// is "", and out of every wrapper but source. A wrapper left empty goes.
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
// name field, in it and in the wrappers inside it; nil when nothing is
// left, and false when it cannot be read.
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
// leaves: ambiguous (conflicting sources, a duplicate JSON key) or partial
// (a closed contract reads the second key as an unknown one). Whether the
// keys caused it is decided on the candidates.
func conflictingToolArgumentStatus(parse actionfacts.ParseResult) bool {
	return parse.Status == actionfacts.StatusAmbiguous || parse.Status == actionfacts.StatusPartial
}

// topLevelToolArguments is every member of a JSON object, in order,
// repeated keys included, with compact values.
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
// name (toolArgumentMemberField), in order. A repeated key the field table
// does not review keeps only its last value; a member repeated with the same
// value counts once.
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
// (whose member keys are keys) names for the conflict check: the reader's
// field for its key (conflictingToolArgumentField, the edit tools' text keys
// included). For a generic tool (generic: one ActionFacts has no argument
// contract for) it is the field the reader reads there: a code body is a
// command unless the object names a file target
// (actionfacts.ReadArgumentFieldIn), and an envelope value is read by its
// type, a string as a command text and an array as an argv
// (actionfacts.ArgumentValueField, rel-1-0-10:GAP-2336).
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
// reads as a command (command and its aliases, or argv), directly or in a
// wrapper object it reads the fields of (input, parameters, request).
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
// conflict check, and whether ActionFacts reviews it: the reader's field
// (actionfacts.ReadArgumentField: keys equal but for letter case, and the
// aliases it folds onto one field), plus the edit tools' text keys. Any
// other key names its lower-case form.
func conflictingToolArgumentField(key string) (string, bool) {
	// The reader's own aliases come from the reader, so the two cannot drift
	// (substrate-1:GAP-1132, the GAP-1128 class); only the edit-tool keys,
	// which the generic reader does not read, are spelled here.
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
// call carries it in, with no HTML escaping (as encodeToolArguments), so the
// text fallback reads the text the call sent.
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
// carries it (no HTML escaping, so the text fallback reads the same text).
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
// keys as each of its candidates, so a dangerous value under either key
// gets its own rule finding. A shell or file-write call also takes a
// conservative CRITICAL finding: the call itself cannot be verified, so it
// never falls through to allow. Like every finding, it only blocks where the
// call is enforcement-capable (observe mode records would_block).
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
	findings = deduplicateTrustedActionFindings(findings)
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
