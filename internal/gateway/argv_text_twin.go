// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// A tool ActionFacts has no argument contract for (an MCP or other generic
// tool) may give the command it runs as a word list: {"argv": [...]},
// {"args": [...]} or a spawn program beside its list ({"command": PROGRAM,
// "args": [...]}, under file, executable or program too). The reader reads the list as
// the command's argv, but a command argument of such a tool is never
// authoritative, and the rules that read a command as text see the list one
// word at a time: {"argv": ["rm", "-rf", "/"]} was allowed where the same
// words as one command text are denied (rel-1-0-10:GAP-2440). The call is also
// judged as that text, its argv text twin. A finding the twin raises that the
// call's own reading does not means the list was not fully checked: the call
// takes the unread-part alert of the unknown tier (ACTION-PARSE-FAILURE, for
// review), never the twin's verdict. A list the rules check as they check its
// text (git status, npm test) is judged as it reads. A command text of more
// than one word beside a list ({"command": "cp a.txt", "args": [...]}: a
// shell spawn joins them, a plain one does not) is a shape the reader does
// not model: its twin is the text with the list after it, and it is only
// ever marked (rel-1-0-10:GAP-2526). A call that wraps its arguments in a
// params object ({"params": {"command": "cp", "args": [...]}}) is read as it
// always was, params being a key the reader does not read (so a credential
// read there keeps its legacy alert); its twin is the command the params
// object gives, so it too is only ever marked. That holds whatever sits
// beside params (a JSON-RPC request: {"method": "tools/call", "params":
// {...}, "id": 1}; a spawn program beside a list in params) and in an
// envelope the reader reads ({"input": {"params": {...}}},
// rel-1-0-10:GAP-2647).

// argvBodyUncheckedTitle is the reason of a word-list command the rules did
// not check as the command it runs.
const argvBodyUncheckedTitle = "This tool runs a command given as a word list that the rules could not check as one command, so the command was not fully checked"

// argvTextTwinRequest is the argv text twin of a generic tool's call whose
// arguments give its command as a word list (actionfacts.ArgumentArgv): the
// same call with the command as one POSIX text ({"command": TEXT}) in place of
// its arguments. It is judged by every reading of the call
// (trustedToolCallFindings), the lanes past the rule dispatch included.
func argvTextTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	return argvTextTwinRequestView(request, false)
}

func argvTextTwinRequestView(request trustedActionRequest, paramsView bool) (trustedActionRequest, bool) {
	input := request.Input
	if request.argvTextTwin {
		return trustedActionRequest{}, false
	}
	if paramsView {
		inner, ok := paramsEnvelopeArgs(input.Args)
		if !ok {
			return trustedActionRequest{}, false
		}
		input.Args = inner
	}
	text, cwd, ok := argumentArgvText(input, true)
	if !ok && paramsView {
		text, ok = paramsCommandText(request.Input)
	}
	if !ok {
		return trustedActionRequest{}, false
	}
	raw, err := json.Marshal(map[string]string{"command": text})
	if err != nil {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Args = raw
	if cwd != "" && input.CWD == "" {
		// A folder the arguments give places the twin's operands too.
		twin.Input.CWD = cwd
	}
	twin.LegacyText = string(raw)
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	twin.argvTextTwin = true
	return twin, true
}

// argumentArgvText is the command text of a generic tool's call whose
// arguments give its command as a word list (actionfacts.ArgumentArgv), with
// the folder they name. With besideText, a command text given beside the
// list is put before it; without, such a call has none.
func argumentArgvText(input actionfacts.Input, besideText bool) (text, cwd string, ok bool) {
	if actionfacts.KnownTool(input.Tool) {
		return "", "", false
	}
	if bytes.IndexByte(input.Args, '[') < 0 {
		return "", "", false
	}
	prefix, argv, cwd, ok := actionfacts.ArgumentArgv(input)
	if !ok || prefix != "" && !besideText {
		return "", "", false
	}
	text = posixCommandText(argv)
	if prefix != "" {
		text = prefix + " " + text
	}
	return text, cwd, true
}

// paramsEnvelopeKey is the key a generic tool's caller may wrap its
// arguments in ({"params": {...}}, as JSON-RPC names them). The reader does
// not read it; the argv text twin and the guards read the command it gives.
const paramsEnvelopeKey = "params"

// paramsEnvelopeDepth bounds the params objects paramsEnvelopeArgs unwraps.
const paramsEnvelopeDepth = 4

// paramsEnvelopeArgs is the arguments a generic tool's call gives in a
// params object, and whether it gives one: the params value with the members
// beside it ({"method": "tools/call", "params": {"command": TEXT}, "id": 1}
// reads as {"method": "tools/call", "command": TEXT, "id": 1}; a program
// beside a list in params as the spawn call it is), at the top level or in
// the one envelope the reader reads in the object (input, parameters,
// request, or an args object), a params object in it unwrapped too. A params value that is not
// an object (a command text), or whose members a member beside it names
// again, is read alone.
func paramsEnvelopeArgs(raw json.RawMessage) (json.RawMessage, bool) {
	return paramsEnvelopeArgsAt(raw, paramsEnvelopeDepth, true)
}

// paramsValueArgs keeps the params value independent of its siblings. The
// merged view above is needed for a split spawn program and argv, but a
// sibling command must not replace a command the params value names itself.
func paramsValueArgs(raw json.RawMessage) (json.RawMessage, bool) {
	return paramsEnvelopeArgsAt(raw, paramsEnvelopeDepth, false)
}

func paramsEnvelopeArgsAt(raw json.RawMessage, depth int, mergeSiblings bool) (json.RawMessage, bool) {
	if depth == 0 || bytes.IndexByte(raw, '{') < 0 {
		return nil, false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil, false
	}
	var params, envelopes []string
	for key := range object {
		switch {
		case strings.ToLower(key) == paramsEnvelopeKey:
			params = append(params, key)
		default:
			// The reader reads into an envelope field and into an args
			// object ({"args": {"params": {...}}}, rel-1-0-10:GAP-2742); an
			// args list is an argv.
			field, _ := actionfacts.ReadArgumentField(key)
			if field == "nested" || field == "args" && bytes.HasPrefix(bytes.TrimSpace(object[key]), []byte("{")) {
				envelopes = append(envelopes, key)
			}
		}
	}
	switch {
	case len(params) == 1:
		args := object[params[0]]
		if mergeSiblings {
			args = paramsWithSiblings(object, params[0])
		}
		if inner, ok := paramsEnvelopeArgsAt(args, depth-1, mergeSiblings); ok {
			return inner, true
		}
		return args, true
	case len(params) == 0 && len(envelopes) == 1:
		return paramsEnvelopeArgsAt(object[envelopes[0]], depth-1, mergeSiblings)
	}
	return nil, false
}

// paramsStandaloneRequest gives the existing params twins a second, bounded
// view with only the params value. Its wrapper keeps their command-text and
// code-body rules identical to the merged view, while clearing the call's
// outer command and argv so they cannot suppress the params reading.
func paramsStandaloneRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	raw, ok := paramsValueArgs(request.Input.Args)
	if !ok {
		return trustedActionRequest{}, false
	}
	merged, ok := paramsEnvelopeArgs(request.Input.Args)
	if !ok {
		return trustedActionRequest{}, false
	}
	if bytes.Equal(bytes.TrimSpace(raw), bytes.TrimSpace(merged)) {
		outerSuppresses := request.Input.Command != "" || len(request.Input.Argv) > 0
		if !outerSuppresses {
			var top map[string]json.RawMessage
			if json.Unmarshal(request.Input.Args, &top) == nil && len(top) > 1 {
				outerSuppresses = true
			}
		}
		if !outerSuppresses {
			return trustedActionRequest{}, false
		}
	}
	wrapped, err := json.Marshal(map[string]json.RawMessage{paramsEnvelopeKey: raw})
	if err != nil {
		return trustedActionRequest{}, false
	}
	view := request
	view.Input.Command, view.Input.Argv, view.Input.Args = "", nil, wrapped
	view.Input.SpawnApart = false
	view.LegacyText = string(wrapped)
	view.conflictSource = nil
	return view, true
}

// paramsWithSiblings is the params member key of object with the members
// beside it: the members of a params object and its siblings in one object,
// or the params value alone when it is no object or a sibling names one of
// its members again.
func paramsWithSiblings(object map[string]json.RawMessage, key string) json.RawMessage {
	value := object[key]
	if len(object) == 1 {
		return value
	}
	var inner map[string]json.RawMessage
	if bytes.IndexByte(value, '{') < 0 || json.Unmarshal(value, &inner) != nil || inner == nil {
		return value
	}
	names := make(map[string]bool, len(inner))
	for member := range inner {
		names[paramsMemberName(member)] = true
	}
	for member, sibling := range object {
		if member == key {
			continue
		}
		if names[paramsMemberName(member)] {
			return value
		}
		inner[member] = sibling
	}
	joined, err := json.Marshal(inner)
	if err != nil {
		return value
	}
	return joined
}

// paramsMemberName is the field the reader reads an argument key as, or the
// key itself when it reads none: two keys with one name collide.
func paramsMemberName(key string) string {
	if field, ok := actionfacts.ReadArgumentField(key); ok {
		return field
	}
	return strings.ToLower(key)
}

// paramsCommandText is the command text a generic tool's params object
// gives: a text value of its own, or the command text the reader reads in it
// (actionfacts.ArgumentCommand).
func paramsCommandText(input actionfacts.Input) (string, bool) {
	if actionfacts.KnownTool(input.Tool) {
		return "", false
	}
	inner, ok := paramsEnvelopeArgs(input.Args)
	if !ok {
		return "", false
	}
	var text string
	if json.Unmarshal(inner, &text) == nil {
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return "", false
		}
		return text, true
	}
	input.Args = inner
	return actionfacts.ArgumentCommand(input)
}

// paramsGuardView gives the hook and self-protection guards the params
// command as a separate reading. They must also keep the call's own command:
// a benign outer argv does not authorize a protected command in params.
func paramsGuardView(request trustedActionRequest) (trustedActionRequest, bool) {
	if actionfacts.KnownTool(request.Input.Tool) {
		return trustedActionRequest{}, false
	}
	inner, ok := paramsEnvelopeArgs(request.Input.Args)
	if !ok {
		return trustedActionRequest{}, false
	}
	view := request
	view.Input.Command, view.Input.Argv, view.Input.Args = "", nil, inner
	view.Input.SpawnApart = false
	view.LegacyText = string(inner)
	var stringValue string
	if json.Unmarshal(inner, &stringValue) == nil {
		text, ok := paramsCommandText(request.Input)
		if !ok {
			return trustedActionRequest{}, false
		}
		view.Input.Command, view.Input.Args = text, nil
	}
	return view, true
}

func paramsGuardViews(request trustedActionRequest) []trustedActionRequest {
	var views []trustedActionRequest
	if view, ok := paramsGuardView(request); ok {
		views = append(views, view)
	}
	if standalone, ok := paramsStandaloneRequest(request); ok {
		if view, ok := paramsGuardView(standalone); ok {
			views = append(views, view)
		}
	}
	return views
}

// withArgvTextTwinMark returns findings, the findings of a word-list call,
// with the unread-part alert when its argv text twin raised a finding they
// do not hold (argvTextTwinProvesMore).
func withArgvTextTwinMark(findings, twin []RuleFinding, enforcementCapable bool) []RuleFinding {
	if !argvTextTwinProvesMore(findings, twin) {
		return findings
	}
	return withArgvBodyUncheckedMark(findings, enforcementCapable)
}

// withArgvBodyUncheckedMark returns findings with the unread-part alert of a
// word-list call the rules did not check as the command it runs.
func withArgvBodyUncheckedMark(findings []RuleFinding, enforcementCapable bool) []RuleFinding {
	return withSimpleCommandFindings(findings,
		unreadPartAlert(unreadPartFindings(argvBodyUncheckedTitle, enforcementCapable), enforcementCapable))
}

// argvTextTwinProvesMore reports a finding of twin, past a record, that
// findings do not hold, or hold only as an alert where twin may block. The
// twin's own unknown tier (a limit of its text reading) is not one, unless it
// is the floor of a DefenseClaw state write the twin's reading proves
// (withPartialStateWriteFloor): a generic tool's command text is never read
// in full, so its state writes are proven by that floor alone.
func argvTextTwinProvesMore(findings, twin []RuleFinding) bool {
	for _, proven := range twin {
		if proven.Proof.Recorded() {
			continue
		}
		key := trustedActionFindingKey(proven.RuleID)
		if key == trustedActionFindingKey(evaluationLimitRuleID) && partialStateWriteFloor(proven) {
			if !stateWriteHeld(findings) {
				return true
			}
			continue
		}
		if key == trustedActionFindingKey(parseFailureRuleID) ||
			key == trustedActionFindingKey(evaluationLimitRuleID) {
			continue
		}
		held := false
		for _, finding := range findings {
			if trustedActionFindingKey(finding.RuleID) != key || finding.Proof.Recorded() {
				continue
			}
			if finding.contributesToEnforcement() || !proven.contributesToEnforcement() {
				held = true
				break
			}
		}
		if !held {
			return true
		}
	}
	return false
}

// partialStateWriteFloor reports the unknown-tier finding of a DefenseClaw
// state write only a partial reading proves (withPartialStateWriteFloor).
func partialStateWriteFloor(finding RuleFinding) bool {
	return strings.Contains(finding.Evidence, partialStateWriteReason)
}

// stateWriteHeld reports findings that hold a DefenseClaw state write past a
// record: the write itself, or the floor of a partial reading of it.
func stateWriteHeld(findings []RuleFinding) bool {
	for _, finding := range findings {
		if finding.Proof.Recorded() || !finding.contributesToEnforcement() {
			continue
		}
		if canonicalTrustedRuleID(finding.RuleID) == canonicalTrustedRuleID(stateWriteRuleID) ||
			trustedActionFindingKey(finding.RuleID) == trustedActionFindingKey(evaluationLimitRuleID) && partialStateWriteFloor(finding) {
			return true
		}
	}
	return false
}

// posixCommandText is argv as one POSIX command text: each word bare when it
// is plain, else single-quoted, so the text runs the same words.
func posixCommandText(argv []string) string {
	var text strings.Builder
	for index, word := range argv {
		if index > 0 {
			text.WriteByte(' ')
		}
		if posixBareWord(word, index == 0) {
			text.WriteString(word)
			continue
		}
		text.WriteByte('\'')
		text.WriteString(strings.ReplaceAll(word, "'", `'\''`))
		text.WriteByte('\'')
	}
	return text.String()
}

// posixBareWord reports a word a POSIX shell reads as itself: plain ASCII
// with no quoting, expansion or operator character. A first word with = is
// quoted, or it would read as an assignment.
func posixBareWord(word string, first bool) bool {
	if word == "" {
		return false
	}
	for index := 0; index < len(word); index++ {
		c := word[index]
		switch {
		case c >= utf8.RuneSelf:
			return false
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '=':
			if first {
				return false
			}
		case strings.IndexByte("_@%+:,./-", c) >= 0:
		default:
			return false
		}
	}
	return true
}
