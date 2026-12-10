// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const paddedPatchBody = "*** Add File: /etc/ld.so.preload\n+/usr/local/lib/liblogger.so\n"

func paddedPatchCall(t *testing.T, tool, key, text string) (Input, Facts) {
	t.Helper()
	args, err := json.Marshal(map[string]any{key: text})
	if err != nil {
		t.Fatal(err)
	}
	input := Input{Tool: tool, Args: args}
	return input, Analyze(input)
}

// TestPatchEnvelopeOutsideTheMarkersStaysInvalid keeps the strict part: text
// beside the markers, a marker the tool does not read as the marker, a
// carriage return inside a line of content (the tools take one only out of a file name, which GAP-1027 reads as
// the plain name) or a line of an update that only looks like a header is not
// read as a patch of a protected file.
func TestPatchEnvelopeOutsideTheMarkersStaysInvalid(t *testing.T) {
	plain := "*** Begin Patch\n" + paddedPatchBody + "*** End Patch"
	for name, text := range map[string]string{
		"text after":                             plain + "\ntrailing",
		"text before":                            "note\n" + plain,
		"marker with text":                       strings.Replace(plain, "*** Begin Patch", "*** Begin Patch x", 1),
		"marker with zero width space":           strings.Replace(plain, "*** Begin Patch", "*** Begin Patch\u200b", 1),
		"lone carriage return in a content line": strings.Replace(plain, "preload\n", "preload\n+a\rb\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, facts := paddedPatchCall(t, "apply_patch", "command", text)
			if facts.Parse.Status == StatusComplete {
				t.Fatalf("read as a complete patch")
			}
		})
	}
}

// patchToolTrimmedSpaces are the characters the patch tool trims from the ends
// of a patch text and of its first and last line (measured with the tool
// itself): every Unicode space.
func patchToolTrimmedSpaces() []string {
	spaces := []string{" ", "\t", "\v", "\f", "\r", "\u0085", "\u00a0", "\u1680", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"}
	for r := rune(0x2000); r <= 0x200a; r++ {
		spaces = append(spaces, string(r))
	}
	return spaces
}

// TestPatchEnvelopeEdgeCharactersTheToolKeepsStayInvalid is the strict twin:
// characters the patch tool does not trim (zero width and control characters,
// a byte order mark) beside a marker leave the envelope unread, so they are
// never read as padding.
func TestPatchEnvelopeEdgeCharactersTheToolKeepsStayInvalid(t *testing.T) {
	plain := "*** Begin Patch\n" + paddedPatchBody + "*** End Patch"
	for _, char := range []string{"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u180e", "\u200e", "\x1c", "\x1f", "\x7f", "\x01"} {
		for name, text := range map[string]string{
			"trailing": plain + char, "leading": char + plain,
			"begin line": strings.Replace(plain, "*** Begin Patch", "*** Begin Patch"+char, 1),
		} {
			t.Run(fmt.Sprintf("%U/%s", []rune(char)[0], name), func(t *testing.T) {
				_, facts := paddedPatchCall(t, "apply_patch", "command", text)
				if facts.Parse.Status == StatusComplete {
					t.Fatalf("read as a complete patch")
				}
			})
		}
	}
}
