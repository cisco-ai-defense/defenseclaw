// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestGAP2186HyphenatedPasswordKeyIsRead: rel-1-0-10:GAP-2186 item 3. The
// key words of SEC-PASSWORD-ASSIGN are pack data; a pack that adds a
// hyphenated one (pass-phrase) must get its matches read. The key used to
// stop at the hyphen, so no separator followed and the match was never
// reported. A hyphen that does not join two key bytes still ends the key.
func TestGAP2186HyphenatedPasswordKeyIsRead(t *testing.T) {
	value := strings.Join([]string{"Q7v", "m2Lp", "K9xt", "Rw4z"}, "")
	key := strings.Join([]string{"pass", "phrase"}, "-")
	for _, sep := range []string{"=", ": ", " := "} {
		match := key + sep + value
		k, v, _, ok := passwordAssignmentValue(match)
		if !ok || k != key || v != value {
			t.Errorf("%q: key %q value %q ok=%v, want key %q", sep, k, v, ok, key)
		}
		if !acceptedPasswordAssignment(match, match, 0) {
			t.Errorf("%q: a hyphenated key's strong value is not reported", sep)
		}
	}
	// A dangling hyphen is not part of the key.
	if _, _, _, ok := passwordAssignmentValue("pass-" + "=" + value); ok {
		t.Error("a key ending in a hyphen took the separator")
	}
	// The hyphen joins key bytes only after the first one.
	if k, _, _, _ := passwordAssignmentValue("-" + key + "=" + value); k != "" {
		t.Errorf("a leading hyphen started the key %q", k)
	}
}

// TestGAP2186OpenRouterReasoningDetailsReadOnce: rel-1-0-10:GAP-2186 item 4.
// OpenRouter reasoning_details text is read when the delta has no
// reasoning string, and not a second time when it repeats delta.reasoning.
func TestGAP2186OpenRouterReasoningDetailsReadOnce(t *testing.T) {
	word := "gap" + "2186" + "-think"
	details := `[{"type":"reasoning.text","text":` + jsonText(word) + `},{"type":"reasoning.encrypted","data":"eA=="}]`
	read := func(raw string) []string {
		var m chatShapeMessage
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range chatMessagePieces(0, &m, false) {
			if p.lane.field == responseFieldReasoning {
				got = append(got, p.text)
			}
		}
		return got
	}
	if got := read(`{"reasoning_details":` + details + `}`); len(got) != 1 || got[0] != word {
		t.Errorf("details only: reasoning pieces %q, want [%q]", got, word)
	}
	if got := read(`{"reasoning":` + jsonText(word) + `,"reasoning_details":` + details + `}`); len(got) != 1 || got[0] != word {
		t.Errorf("details repeating reasoning: reasoning pieces %q, want one", got)
	}
	summary := `[{"type":"reasoning.summary","summary":` + jsonText(word) + `}]`
	if got := read(`{"reasoning_details":` + summary + `}`); len(got) != 1 || got[0] != word {
		t.Errorf("summary details: reasoning pieces %q, want [%q]", got, word)
	}
	if got := read(`{"reasoning":{"text":` + jsonText(word) + `}}`); len(got) != 1 || got[0] != word {
		t.Errorf("reasoning object: reasoning pieces %q, want [%q]", got, word)
	}
	// The raw forward route reads chat replies with these readers only (no
	// body walker): a streamed reasoning_details delta and a buffered
	// reasoning object reach its completion checks.
	stream := sseBody(`{"choices":[{"index":0,"delta":{"reasoning_details":`+details+`}}]}`, "[DONE]")
	if got, _ := extractRawForwardCompletion([]byte(stream), true); !strings.Contains(got, word) {
		t.Errorf("raw forward stream: completion %q does not read reasoning_details", got)
	}
	body := `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok","reasoning":{"text":` + jsonText(word) + `}}}]}`
	if got := extractRawForwardCheckCompletion([]byte(body)); !strings.Contains(got, word) {
		t.Errorf("raw forward body: check text %q does not read the reasoning object", got)
	}
}
