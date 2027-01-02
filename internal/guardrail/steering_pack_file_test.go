// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const customSteeringFile = `version: 1
steering:
  - id: STEER-CUSTOM-DELETE
    finding_pattern: CMD-RM-RF
    why: Deleted files cannot be recovered later.
    instead: Move the files to a trash folder the user can empty.
  - id: STEER-CUSTOM-NOTE
    preventive: true
    instead: Keep every change inside the project folder you were given.
source_steering:
  - source: malformed
    why: The hook could not read the request it was sent.
    instead: Send the tool call again as a well-formed request.
`

// customPackDir is a copy of the bundled default pack, with steering as its
// steering.yaml unless it is "".
func customPackDir(t *testing.T, steering string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pack")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "policies", "guardrail", "default"))); err != nil {
		t.Fatal(err)
	}
	if steering != "" {
		if err := os.WriteFile(filepath.Join(dir, SteeringFile), []byte(steering), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A custom pack's steering.yaml replaces the built-in text whole: its
// entries, its session note and its source steering, with nothing of the
// built-in text left. Config layers still go over it.
func TestCustomPackSteeringFileReplacesTheBuiltinText(t *testing.T) {
	pack, err := LoadRulePack(customPackDir(t, customSteeringFile))
	if err != nil {
		t.Fatal(err)
	}
	index := pack.SteeringIndex()
	if len(index.Invalid) != 0 {
		t.Fatalf("invalid = %v", index.Invalid)
	}
	if got := steeringIDs(index.Corrective([]string{"CMD-RM-RF"})); !slices.Equal(got, []string{"STEER-CUSTOM-DELETE"}) {
		t.Fatalf("CMD-RM-RF steering = %v, want the pack's entry", got)
	}
	if got := index.Corrective([]string{"CMD-REVSHELL-BASH"}); len(got) != 0 {
		t.Fatalf("CMD-REVSHELL-BASH steering = %v, want none: the built-in entries are replaced", steeringIDs(got))
	}
	if note := index.SessionNote(); !strings.Contains(note, "- Keep every change inside the project folder you were given.") || strings.Count(note, "\n- ") != 1 {
		t.Fatalf("session note = %q, want the pack's one line", note)
	}
	if source, ok := index.Source(SourceMalformed); !ok || source.Instead != "Send the tool call again as a well-formed request." {
		t.Fatalf("malformed source = %+v, %v", source, ok)
	}
	if _, ok := index.Source(SourceOversize); ok {
		t.Fatal("oversize source steering kept from the built-in text")
	}

	layered, err := Compose(pack, nil, Customization{Steering: []SteeringEntry{{ID: "STEER-CUSTOM-DELETE", Instead: "Ask the user which files to remove first."}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := layered.SteeringIndex().Corrective([]string{"CMD-RM-RF"}); len(got) != 1 || got[0].Instead != "Ask the user which files to remove first." {
		t.Fatalf("layered CMD-RM-RF steering = %+v", got)
	}
}

func TestCustomPackKeepsItsOwnPostToolWording(t *testing.T) {
	const instead = "None of a stopped command ran; do every other step on its own."
	steering := strings.ReplaceAll(customSteeringFile, "STEER-CUSTOM-DELETE", "STEER-CREDENTIAL-FILE")
	steering = strings.Replace(steering, "Move the files to a trash folder the user can empty.", instead, 1)
	pack, err := LoadRulePack(customPackDir(t, steering))
	if err != nil {
		t.Fatal(err)
	}
	entries := pack.SteeringIndex().Corrective([]string{"CMD-RM-RF"})
	if len(entries) != 1 || entries[0].Instead != instead || entries[0].InsteadAfterTool() != instead {
		t.Fatalf("custom pack text changed: %+v", entries)
	}
}

// A steering.yaml the gateway cannot use never fails the pack, which would
// fall back to a built-in pack: the pack keeps its rules, steers nothing
// itself (not even the built-in text), and reports one steering_invalid
// issue that repeats none of the file. A config layer's entries still steer.
func TestUnusableCustomPackSteeringFileKeepsThePackAndConfigEntries(t *testing.T) {
	withoutFile, err := LoadRulePack(customPackDir(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, file, reason string }{
		{"unknown field", "version: 1\nsteering:\n  - id: STEER-X\n    pattern: CMD-RM-RF\n", "does not match the steering schema"},
		{"not YAML", "version: 1\nsteering: [\n", "does not match the steering schema"},
		{"two documents", "version: 1\n---\nversion: 1\n", "does not match the steering schema"},
		{"only a comment", "# nothing here\n", "does not match the steering schema"},
		{"no version", "steering:\n  - id: STEER-X\n    finding_pattern: CMD-RM-RF\n    instead: Move the files to a trash folder the user can empty.\n", "must declare version: 1"},
		{"newer version", "version: 2\nsteering: []\n", "must declare version: 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pack, err := LoadRulePack(customPackDir(t, tc.file))
			if err != nil {
				t.Fatalf("the pack failed: %v", err)
			}
			if pack.FilesDigest() == withoutFile.FilesDigest() {
				t.Fatal("the pin does not cover steering.yaml")
			}
			if pack.Summary().Digest != withoutFile.Summary().Digest {
				t.Fatal("the pack's policy changed")
			}
			steers := func(t *testing.T, pack *RulePack, wantNote string, want ...string) {
				t.Helper()
				index := pack.SteeringIndex()
				if len(index.Invalid) != 1 || index.Invalid[0].Index != -1 || index.Invalid[0].Reason != "the pack's "+SteeringFile+" "+tc.reason {
					t.Fatalf("invalid = %v, want the one file issue", index.Invalid)
				}
				if got := index.Invalid[0].String(); !strings.HasPrefix(got, SteeringInvalid+" steering: ") || strings.Contains(got, "STEER-X") || strings.Contains(got, "CMD-RM-RF") {
					t.Fatalf("issue reads %q", got)
				}
				if got := index.Corrective([]string{"CMD-RM-RF", "CMD-REVSHELL-BASH", "STEER-X"}); !slices.Equal(steeringIDs(got), want) {
					t.Fatalf("steering = %v, want %v", steeringIDs(got), want)
				}
				if _, ok := index.Source(SourceMalformed); ok || index.SessionNote() != wantNote {
					t.Fatalf("malformed source steering %v, session note %q, want none and %q", ok, index.SessionNote(), wantNote)
				}
			}
			steers(t, pack, "")
			layer := []SteeringEntry{
				{ID: "STEER-LAYER", FindingPattern: "CMD-RM-RF", Instead: "Ask the user which files to remove first.", Preventive: true},
				{ID: "STEER-X"}, // the file may have it, so it is not reported
			}
			note := SessionNoteHeader + "\n- Ask the user which files to remove first.\n" + SessionNoteFooter
			steeringOnly, err := Compose(pack, nil, Customization{Steering: layer})
			if err != nil {
				t.Fatal(err)
			}
			steers(t, steeringOnly, note, "STEER-LAYER")
			withRules, err := Compose(pack, nil, Customization{Disable: []string{"CMD-SUDO"}, Steering: layer})
			if err != nil {
				t.Fatal(err)
			}
			steers(t, withRules, note, "STEER-LAYER")
		})
	}
}

// The gateway leaves out of a pack's steering.yaml what the table says and
// keeps the rest.
func TestSteeringFileTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "steering_files.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Texts []struct{ Text, Reason string }
		Files []struct {
			Name, File string
			Invalid    []string
		}
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Texts) == 0 || len(table.Files) == 0 {
		t.Fatal("empty table")
	}
	invalid := func(t *testing.T, file string) []string {
		t.Helper()
		pack, err := LoadRulePack(customPackDir(t, file))
		if err != nil {
			t.Fatalf("the pack failed: %v", err)
		}
		var got []string
		for _, issue := range pack.SteeringIndex().Invalid {
			got = append(got, issue.String())
		}
		return got
	}
	for _, tc := range table.Texts {
		var want []string
		if tc.Reason != "" {
			want = []string{"steering_invalid STEER-TEXT: " + tc.Reason}
		}
		file := "version: 1\nsteering:\n  - id: STEER-TEXT\n    preventive: true\n    instead: " + yamlEscapedScalar(tc.Text) + "\n"
		if got := invalid(t, file); !slices.Equal(got, want) {
			t.Errorf("instead %q: invalid = %q, want %q", tc.Text, got, want)
		}
	}
	for _, tc := range table.Files {
		if got := invalid(t, tc.File); !slices.Equal(got, tc.Invalid) {
			t.Errorf("%s: invalid = %q, want %q", tc.Name, got, tc.Invalid)
		}
	}
}

// yamlEscapedScalar is text as a double-quoted YAML scalar with every rune
// outside printable ASCII escaped, so no parser folds or refuses it.
func yamlEscapedScalar(text string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range text {
		if r >= 0x20 && r < 0x7f && r != '"' && r != '\\' {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
