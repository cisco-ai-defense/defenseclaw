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
// ever marked (rel-1-0-10:GAP-2526).

// argvBodyUncheckedTitle is the reason of a word-list command the rules did
// not check as the command it runs.
const argvBodyUncheckedTitle = "This tool runs a command given as a word list that the rules could not check as one command, so the command was not fully checked"

// argvTextTwinRequest is the argv text twin of a generic tool's call whose
// arguments give its command as a word list (actionfacts.ArgumentArgv): the
// same call with the command as one POSIX text ({"command": TEXT}) in place of
// its arguments. It is judged by every reading of the call
// (trustedToolCallFindings), the lanes past the rule dispatch included.
func argvTextTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	input := request.Input
	if request.argvTextTwin {
		return trustedActionRequest{}, false
	}
	text, cwd, ok := argumentArgvText(input, true)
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
	if actionfacts.KnownTool(input.Tool) || bytes.IndexByte(input.Args, '[') < 0 {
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

// withArgvTextTwinMark returns findings, the findings of a word-list call,
// with the unread-part alert when its argv text twin raised a finding they
// do not hold (argvTextTwinProvesMore).
func withArgvTextTwinMark(findings, twin []RuleFinding, enforcementCapable bool) []RuleFinding {
	if !argvTextTwinProvesMore(findings, twin) {
		return findings
	}
	return withSimpleCommandFindings(findings,
		unreadPartAlert(unreadPartFindings(argvBodyUncheckedTitle, enforcementCapable), enforcementCapable))
}

// argvTextTwinProvesMore reports a finding of twin, past a record, that
// findings do not hold, or hold only as an alert where twin may block. The
// twin's own unknown tier (a limit of its text reading) is not one.
func argvTextTwinProvesMore(findings, twin []RuleFinding) bool {
	for _, proven := range twin {
		if proven.Proof.Recorded() {
			continue
		}
		key := trustedActionFindingKey(proven.RuleID)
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
