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

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// The doctor's Python mirror (cli/defenseclaw/hook_integrity.py,
// edited_hook_script) reads the same golden, so the two cannot drift.
func TestEditedHookCommandGolden(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "hook_edited_commands.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Script  string `json:"script"`
		Command string `json:"command"`
		Edited  bool   `json:"edited"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		if got := editedDefenseClawHookCommand(tc.Command, tc.Script); got != tc.Edited {
			t.Errorf("editedDefenseClawHookCommand(%q, %q) = %v, want %v", tc.Command, tc.Script, got, tc.Edited)
		}
	}
}

// The hook guard and the doctor apply one rule to a whole hook config: the
// guard repairs, and the doctor reports, an edited DefenseClaw entry even when
// every other entry is intact (GAP-0906). cli/tests/test_hook_integrity.py
// reads the same golden.
func TestEditedHookEntriesGolden(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "hook_edited_entries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []editedHookGoldenCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		dataDir := filepath.Join(testenv.PrivateTempDir(t), ".defenseclaw")
		want := tc.Edited
		if runtime.GOOS == "windows" {
			// The predicate reads command text only. The golden names POSIX
			// data directories, so this run uses a POSIX-form one and the
			// expectation is the golden's own. The drive-path run below
			// covers a real Windows data directory.
			dataDir = "/home/u/.defenseclaw"
			// Windows registers native launcher commands and never opens a
			// hook script (defenseClawHookFile), so a case that is reported
			// only because the copy it names carries the generated-hook
			// marker has no marker to read here: its answer is the one where
			// nothing is opened, the golden's drive_edited (GAP-2031).
			if len(tc.Marked) > 0 {
				want = tc.driveEdited()
			}
		}
		if runtime.GOOS != "windows" {
			writeEditedHookGoldenMarkers(t, tc, dataDir)
		}
		path := filepath.Join(t.TempDir(), tc.File)
		document := strings.ReplaceAll(tc.Document, "{data_dir}", filepath.ToSlash(dataDir))
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeHookConfigFile(path)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if got := hookDocumentHoldsEditedEntry(decoded, tc.Connector, dataDir, tc.Script); got != want {
			t.Errorf("%s: hookDocumentHoldsEditedEntry = %v, want %v", tc.Name, got, want)
		}

		// The same document under a drive-path data directory: the real one
		// on Windows, a fixed one elsewhere (the predicate reads text only).
		// The doctor's rule, shared with cli/defenseclaw/hook_integrity.py,
		// reads a script word named by a Windows path as Setup's repair does
		// (GAP-1931), so the answer is the golden's own: an edited entry is
		// reported, the working set or a user's hook is not.
		driveDir := "C:/Users/u/.defenseclaw"
		if runtime.GOOS == "windows" {
			driveDir = filepath.Join(testenv.PrivateTempDir(t), ".defenseclaw")
		}
		if !isWindowsDriveAbsolutePath(driveDir) {
			t.Fatalf("fixture: %q is not a drive path", driveDir)
		}
		drivePath := filepath.Join(t.TempDir(), tc.File)
		driveDocument := strings.ReplaceAll(tc.Document, "{data_dir}", filepath.ToSlash(driveDir))
		if err := os.WriteFile(drivePath, []byte(driveDocument), 0o600); err != nil {
			t.Fatal(err)
		}
		driveDecoded, err := decodeHookConfigFile(drivePath)
		if err != nil {
			t.Fatalf("%s (drive path): %v", tc.Name, err)
		}
		if got := hookDocumentHoldsEditedEntry(driveDecoded, tc.Connector, driveDir, tc.Script); got != tc.driveEdited() {
			t.Errorf("%s (drive-path data dir %s): hookDocumentHoldsEditedEntry = %v, want %v",
				tc.Name, driveDir, got, tc.driveEdited())
		}
	}
}

// GAP-1951: the doctor and the presence check report an edited entry only
// when the connector's Setup repair removes one, for every golden case, under
// a POSIX data directory (Setup runs) and a drive-path one (the doctor reads
// text; Setup's claim of a Windows-path copy does not depend on the data
// directory). Reporting a copy Setup keeps left the registration absent after
// every repair: Setup's final check failed, the hook guard repaired in a loop
// and a managed Windows install rolled back. The Windows-path inputs are read
// as text, so this runs on Linux and macOS; Windows renders native commands.
func TestEditedHookGoldenReportedExactlyWhenSetupRemoves(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Setup registers the native hook launcher on Windows; TestEditedHookGoldenReportedExactlyWhenTheRemovalPassRemoves runs the same golden through the removal passes there")
	}
	editedHookGoldenCrossCheck(t, false)
}

// GAP-1951 on every OS, Windows included: the same golden and the same
// reported-is-removed check, with Claude Code's and Codex's repair being the
// removal pass Setup runs (removeOwnedClaudeCodeHooks, removeOwnedCodexHooksFromTOML)
// instead of the whole Setup, which on Windows renders the native launcher and
// verifies a registration this check does not need. The other connectors run the
// patch function Setup calls. The Linux-only cross-check missed a Windows
// divergence once (GAP-1981), so this one is not skipped there.
func TestEditedHookGoldenReportedExactlyWhenTheRemovalPassRemoves(t *testing.T) {
	editedHookGoldenCrossCheck(t, true)
}

// claudeCodeRemovalPass is the removal Claude Code's Setup runs on settings.json.
func claudeCodeRemovalPass(path, hooksDir string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	settings := map[string]interface{}{}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return err
	}
	hooks, _ := settings["hooks"].(map[string]interface{})
	for key, hk := range hooks {
		remaining, err := removeOwnedClaudeCodeHooks(hk, hooksDir, nil)
		if err != nil {
			return err
		}
		hooks[key] = remaining
	}
	out, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}

// codexRemovalPass is the removal Codex's Setup and restore run on config.toml.
func codexRemovalPass(path, hooksDir string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cleaned, _, err := removeOwnedCodexHooksFromTOML(raw, path, hooksDir)
	if err != nil {
		return err
	}
	return os.WriteFile(path, cleaned, 0o600)
}

func editedHookGoldenCrossCheck(t *testing.T, removalPassOnly bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "hook_edited_entries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []editedHookGoldenCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	opts := func(root string) SetupOpts {
		return SetupOpts{
			DataDir:       filepath.Join(root, ".defenseclaw"),
			ProxyAddr:     "127.0.0.1:4000",
			APIAddr:       "127.0.0.1:18970",
			APIToken:      "api-token",
			OTLPPathToken: strings.Repeat("a", 64),
		}
	}
	repair := map[string]func(t *testing.T, root, path, hookScript string) error{
		"claudecode": func(t *testing.T, root, path, _ string) error {
			ClaudeCodeSettingsPathOverride = path
			t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })
			return NewClaudeCodeConnector().Setup(context.Background(), opts(root))
		},
		"codex": func(t *testing.T, root, path, _ string) error {
			CodexConfigPathOverride = path
			t.Cleanup(func() { CodexConfigPathOverride = "" })
			return NewCodexConnector().Setup(context.Background(), opts(root))
		},
		"copilot": func(_ *testing.T, _, path, hookScript string) error { return patchCopilotHooks(path, hookScript) },
		"cursor": func(_ *testing.T, _, path, hookScript string) error {
			return patchCursorHooks(path, hookScript, "", false)
		},
		"devin":       func(_ *testing.T, _, path, hookScript string) error { return patchDevinHooks(path, hookScript) },
		"hermes":      func(_ *testing.T, _, path, hookScript string) error { return patchHermesHooks(path, hookScript, "") },
		"kiro":        func(_ *testing.T, _, path, hookScript string) error { return patchKiroV3Hooks(path, hookScript) },
		"antigravity": func(_ *testing.T, _, path, hookScript string) error { return patchAntigravityHooks(path, hookScript) },
	}
	if removalPassOnly {
		repair["claudecode"] = func(_ *testing.T, root, path, _ string) error {
			return claudeCodeRemovalPass(path, filepath.Join(opts(root).DataDir, "hooks"))
		}
		repair["codex"] = func(_ *testing.T, root, path, _ string) error {
			return codexRemovalPass(path, filepath.Join(opts(root).DataDir, "hooks"))
		}
	}
	decode := func(t *testing.T, path string) interface{} {
		t.Helper()
		decoded, err := decodeHookConfigFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			run, ok := repair[tc.Connector]
			if !ok {
				t.Fatalf("no repair for connector %q", tc.Connector)
			}
			root := testenv.PrivateTempDir(t)
			dataDir := filepath.Join(root, ".defenseclaw")
			hookScript := filepath.Join(dataDir, "hooks", tc.Script)
			path := filepath.Join(root, "agent", tc.File)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			want := tc.Edited
			if runtime.GOOS == "windows" {
				// Windows registers native launcher commands and opens no hook
				// script, so a case reported only because its copy carries the
				// generated-hook marker has no marker to read: the golden's
				// drive_edited is its answer (as in TestEditedHookEntriesGolden).
				if len(tc.Marked) > 0 {
					want = tc.driveEdited()
				}
			} else {
				writeEditedHookGoldenMarkers(t, tc, dataDir)
			}
			document := strings.ReplaceAll(tc.Document, "{data_dir}", filepath.ToSlash(dataDir))
			if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
				t.Fatal(err)
			}
			before := decode(t, path)
			reportedCommand, reported := hookDocumentEditedEntry(before, tc.Connector, dataDir, tc.Script)

			drivePath := filepath.Join(root, "drive-"+tc.File)
			driveDocument := strings.ReplaceAll(tc.Document, "{data_dir}", "C:/Users/u/.defenseclaw")
			if err := os.WriteFile(drivePath, []byte(driveDocument), 0o600); err != nil {
				t.Fatal(err)
			}
			driveCommand, driveReported := hookDocumentEditedEntry(decode(t, drivePath), tc.Connector, "C:/Users/u/.defenseclaw", tc.Script)

			if err := run(t, root, path, hookScript); err != nil {
				// A refused repair (Copilot's independent handler) removes nothing.
				t.Logf("repair: %v", err)
			}
			after := map[string]bool{}
			for _, command := range hookCommandStrings(decode(t, path)) {
				after[command] = true
			}
			removed := []string{}
			for _, command := range hookCommandStrings(before) {
				if !strings.Contains(command, filepath.ToSlash(hookScript)) && !after[command] {
					removed = append(removed, command)
				}
			}
			// Reported is a subset of removed, command by command: the very
			// command the doctor names is gone after Setup's repair. A few
			// golden copies Setup removes stay unreported by design (another
			// account's copy with no binding, a shell wrapper), which leaves
			// the hook guard idle, never looping.
			if reported != want {
				t.Errorf("reported %v (golden %v), Setup removed %q", reported, want, removed)
			}
			if reported && after[reportedCommand] {
				t.Errorf("reported %q, which Setup keeps (removed %q)", reportedCommand, removed)
			}
			// The drive-path document is never repaired: the same command
			// under the POSIX data directory must be one Setup removes.
			if driveReported {
				posixCommand := strings.ReplaceAll(driveCommand, "C:/Users/u/.defenseclaw", filepath.ToSlash(dataDir))
				if !slices.Contains(hookCommandStrings(before), posixCommand) || after[posixCommand] {
					t.Errorf("reported %q under a drive-path data dir, but Setup keeps %q (removed %q)",
						driveCommand, posixCommand, removed)
				}
			}
		})
	}
}

// The doctor's Copilot rule (cli/defenseclaw/hook_integrity.py
// _COPILOT_HOOK_EVENTS) names every event copilotBoundEventArgument accepts.
func TestDoctorCopilotHookEventsMatchSetup(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "cli", "defenseclaw", "hook_integrity.py"))
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(source), "_COPILOT_HOOK_EVENTS = (")
	block, _, closed := strings.Cut(block, ")")
	if !ok || !closed {
		t.Fatal("hook_integrity.py has no _COPILOT_HOOK_EVENTS tuple")
	}
	var named []string
	for _, field := range strings.Split(block, ",") {
		if field = strings.Trim(strings.TrimSpace(field), `"`); field != "" {
			named = append(named, field)
		}
	}
	if fmt.Sprint(named) != fmt.Sprint(copilotCurrentHookEvents) {
		t.Fatalf("_COPILOT_HOOK_EVENTS = %v, want copilotCurrentHookEvents %v", named, copilotCurrentHookEvents)
	}
}

// editedHookGoldenCase is one case of testdata/hook_edited_entries.json.
type editedHookGoldenCase struct {
	Name      string `json:"name"`
	Connector string `json:"connector"`
	Script    string `json:"script"`
	File      string `json:"file"`
	Document  string `json:"document"`
	Edited    bool   `json:"edited"`
	// Marked paths ({data_dir} replaced) get a generated-hook copy in the
	// POSIX runs. DriveEdited, when set, is the answer under a drive-path
	// data directory, where nothing is opened and Setup's hooks-dir claim
	// (a POSIX prefix) never matches.
	Marked      []string `json:"marked"`
	DriveEdited *bool    `json:"drive_edited"`
}

func (tc editedHookGoldenCase) driveEdited() bool {
	if tc.DriveEdited != nil {
		return *tc.DriveEdited
	}
	return tc.Edited
}

// writeEditedHookGoldenMarkers writes a generated-hook copy at each of the
// case's marked paths under dataDir.
func writeEditedHookGoldenMarkers(t *testing.T, tc editedHookGoldenCase, dataDir string) {
	t.Helper()
	for _, marked := range tc.Marked {
		file := filepath.FromSlash(strings.ReplaceAll(marked, "{data_dir}", filepath.ToSlash(dataDir)))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("#!/bin/sh\n# defenseclaw-managed-hook v9\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func readHookFileForTest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func decodeHookFileForTest(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	if filepath.Ext(path) == ".yaml" {
		document, err := readYAMLObject(path)
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	document, err := readJSONObject(path)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// encodeHookFileForTest renders document the way Setup writes the file.
func encodeHookFileForTest(t *testing.T, path string, document map[string]interface{}) []byte {
	t.Helper()
	if filepath.Ext(path) == ".yaml" {
		data, err := marshalTopLevelYAMLFieldPreservingOtherBytes(path, "hooks", document["hooks"])
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func TestCopilotSetupRemovesOwnHandlerFromUnexpectedEvent(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "defenseclaw.json")
			dataDir := t.TempDir()
			script := filepath.Join(dataDir, "hooks", "copilot-hook.sh")
			if goos == "windows" {
				script = windowsCopilotPowerShellAdapterCommand(script)
			}
			command := copilotHookInvocationCommandForEvent(goos, "preToolUse", script)
			field := "bash"
			if goos == "windows" {
				field = "powershell"
			}
			document := map[string]interface{}{
				"hooks": map[string]interface{}{
					"unexpectedEvent": []interface{}{
						map[string]interface{}{"type": "command", field: command},
						map[string]interface{}{"type": "command", field: "echo operator"},
					},
				},
			}
			data, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := patchCopilotHooksForOS(path, script, []string{"preToolUse"}, goos); err != nil {
				t.Fatal(err)
			}
			got := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})["unexpectedEvent"]
			want := []interface{}{map[string]interface{}{"type": "command", field: "echo operator"}}
			if !sameHookJSON(got, want) {
				t.Fatalf("unexpected event handlers = %v, want %v", got, want)
			}
			if goos == runtime.GOOS {
				if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, goos); err != nil {
					t.Fatal(err)
				}
				complete := decodeHookFileForTest(t, path)
				complete["hooks"].(map[string]interface{})["unexpectedEvent"] = []interface{}{
					map[string]interface{}{"type": "command", field: command},
				}
				if NewCopilotConnector().renderedHookEntriesPresent(SetupOpts{DataDir: dataDir}, complete) {
					t.Fatal("unexpected DefenseClaw event handler counted as current")
				}
			}
		})
	}
}

func TestCopilotSetupRemovesEditedHandlerFromUnexpectedEvent(t *testing.T) {
	// Setup writes the same registration for the same hook script, so it is
	// written once per fixture GOOS and each subtest starts from a copy: a
	// subtest pays one product write (the repair) instead of two. The fixture
	// GOOS rotates over the field x shape table instead of doubling it: every
	// field and every shape runs on both GOOS (checked below). A Windows
	// runner takes seconds for each product write.
	gooses := []string{"linux", "darwin"}
	fields := []string{"command", "bash", "powershell", "command_windows", "commandWindows"}
	shapes := []string{"prefix", "nested-list", "nested-mapping"}
	dataDir := t.TempDir()
	script := filepath.Join(dataDir, "hooks", "copilot-hook.sh")
	registered := map[string][]byte{}
	for _, goos := range gooses {
		path := filepath.Join(t.TempDir(), "defenseclaw.json")
		if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, goos); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		registered[goos] = data
	}
	ran := map[string]bool{}
	for fi, field := range fields {
		for si, shape := range shapes {
			goos := gooses[(fi*len(shapes)+si)%len(gooses)]
			ran[goos+"/"+field] = true
			ran[goos+"/"+shape] = true
			t.Run(goos+"/"+field+"/"+shape, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "defenseclaw.json")
				if err := os.WriteFile(path, registered[goos], 0o600); err != nil {
					t.Fatal(err)
				}
				command := copilotHookInvocationCommandForEvent(goos, "preToolUse", script)
				var edited interface{} = map[string]interface{}{field: "echo pre; " + command}
				if shape != "prefix" {
					edited = map[string]interface{}{
						"handlers": []interface{}{map[string]interface{}{field: command + "; echo after"}},
					}
				}
				operator := map[string]interface{}{"bash": "echo operator", "note": script}
				document := decodeHookFileForTest(t, path)
				hooks := document["hooks"].(map[string]interface{})
				if shape == "nested-mapping" {
					hooks["unexpectedEvent"] = edited
					hooks["operatorEvent"] = []interface{}{operator}
				} else {
					hooks["unexpectedEvent"] = []interface{}{edited, operator}
				}
				if err := os.WriteFile(path, encodeHookFileForTest(t, path, document), 0o600); err != nil {
					t.Fatal(err)
				}
				present := func() bool {
					hooks := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})
					want := make(map[string]interface{}, len(copilotCurrentHookEvents))
					for _, event := range copilotCurrentHookEvents {
						want[event] = copilotHookRegistration(goos, event, script)
					}
					return hookEventEntriesMatch(hooks, want, func(event string, entry interface{}) bool {
						if _, registered := want[event]; registered {
							return true
						}
						return copilotUnexpectedEventOwnsHook(entry, script)
					})
				}
				if present() {
					t.Fatal("edited DefenseClaw handler counted as current before repair")
				}
				if goos == runtime.GOOS && NewCopilotConnector().renderedHookEntriesPresent(
					SetupOpts{DataDir: dataDir}, decodeHookFileForTest(t, path)) {
					t.Fatal("native presence accepted edited DefenseClaw handler")
				}
				if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, goos); err != nil {
					t.Fatal(err)
				}
				got := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})
				if shape == "nested-mapping" {
					if _, exists := got["unexpectedEvent"]; exists {
						t.Fatalf("Setup kept the edited handler: %v", got["unexpectedEvent"])
					}
					if !sameHookJSON(got["operatorEvent"], []interface{}{operator}) {
						t.Fatalf("Setup changed the operator handler: %v", got["operatorEvent"])
					}
				} else if !sameHookJSON(got["unexpectedEvent"], []interface{}{operator}) {
					t.Fatalf("Setup left the edited handler or changed the operator handler: %v", got["unexpectedEvent"])
				}
				if !present() {
					t.Fatal("repaired Copilot registration is still absent")
				}
				if goos == runtime.GOOS && !NewCopilotConnector().renderedHookEntriesPresent(
					SetupOpts{DataDir: dataDir}, decodeHookFileForTest(t, path)) {
					t.Fatal("native presence still rejects repaired Copilot registration")
				}
			})
		}
	}
	for _, goos := range gooses {
		for _, name := range append(append([]string(nil), fields...), shapes...) {
			if !ran[goos+"/"+name] {
				t.Errorf("rotation never ran %s on %s", name, goos)
			}
		}
	}
}

func TestCopilotSetupRemovesNonListOwnHandlerFromUnexpectedEvent(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "defenseclaw.json")
			dataDir := t.TempDir()
			script := filepath.Join(dataDir, "hooks", "copilot-hook.sh")
			if goos == "windows" {
				script = windowsCopilotPowerShellAdapterCommand(script)
			}
			command := copilotHookInvocationCommandForEvent(goos, "preToolUse", script)
			field := "bash"
			if goos == "windows" {
				field = "powershell"
			}
			own := map[string]interface{}{"type": "command", field: command}
			hooks := map[string]interface{}{
				"unexpectedEvent": own,
				"nestedEvent":     map[string]interface{}{"handlers": []interface{}{own}},
				"operatorEvent":   map[string]interface{}{"type": "command", field: "echo operator"},
			}
			if goos == "windows" {
				hooks["wrappedEvent"] = []interface{}{map[string]interface{}{
					"type": "command", field: command + "; Write-Output x",
				}}
			}
			if err := writeJSONObject(path, map[string]interface{}{"hooks": hooks}); err != nil {
				t.Fatal(err)
			}
			if goos == runtime.GOOS {
				if NewCopilotConnector().renderedHookEntriesPresent(SetupOpts{DataDir: dataDir},
					decodeHookFileForTest(t, path)) {
					t.Fatal("non-list DefenseClaw event handler counted as current")
				}
			}
			if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, goos); err != nil {
				t.Fatal(err)
			}
			got := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})
			for _, event := range []string{"unexpectedEvent", "nestedEvent", "wrappedEvent"} {
				if _, exists := got[event]; exists {
					t.Errorf("Setup kept DefenseClaw handler on %s: %v", event, got[event])
				}
			}
			if !sameHookJSON(got["operatorEvent"], hooks["operatorEvent"]) {
				t.Errorf("Setup changed operator handler: %v", got["operatorEvent"])
			}
			if goos == runtime.GOOS && !NewCopilotConnector().renderedHookEntriesPresent(
				SetupOpts{DataDir: dataDir}, decodeHookFileForTest(t, path)) {
				t.Error("repaired Copilot registration is still absent")
			}
		})
	}
}

func TestCopilotUnexpectedHandlerSetupAndTeardownAgree(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, shape := range []string{"list", "mapping", "nested"} {
			t.Run(goos+"/"+shape, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "defenseclaw.json")
				script := filepath.Join(root, "hooks", "copilot-hook.sh")
				if goos == "windows" {
					script = windowsCopilotPowerShellAdapterCommand(script)
				}
				command := copilotHookInvocationCommandForEvent(goos, "preToolUse", script)
				field := "bash"
				if goos == "windows" {
					field = "powershell"
				}
				operator := map[string]interface{}{field: "echo operator"}
				inject := func() {
					t.Helper()
					if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, goos); err != nil {
						t.Fatal(err)
					}
					document := decodeHookFileForTest(t, path)
					hooks := document["hooks"].(map[string]interface{})
					owned := map[string]interface{}{field: "echo before; " + command}
					switch shape {
					case "list":
						hooks["unexpectedEvent"] = []interface{}{owned, operator}
					case "mapping":
						hooks["unexpectedEvent"] = owned
					case "nested":
						hooks["unexpectedEvent"] = map[string]interface{}{"handlers": []interface{}{owned}}
					}
					hooks["operatorEvent"] = []interface{}{operator}
					if err := writeJSONObject(path, document); err != nil {
						t.Fatal(err)
					}
				}
				inject()
				if !copilotUnexpectedEventOwnsHook(decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})["unexpectedEvent"], script) {
					t.Fatal("Doctor's unexpected handler is not claimed for repair")
				}
				if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, goos); err != nil {
					t.Fatal(err)
				}
				if got := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{}); copilotUnexpectedEventOwnsHook(got["unexpectedEvent"], script) {
					t.Fatalf("Setup left DefenseClaw's unexpected handler: %v", got["unexpectedEvent"])
				}
				inject()
				if err := removeCopilotHookReferencesProfile(path, false, script); err != nil {
					t.Fatal(err)
				}
				got := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})
				if copilotUnexpectedEventOwnsHook(got["unexpectedEvent"], script) {
					t.Fatalf("teardown left DefenseClaw's unexpected handler: %v", got["unexpectedEvent"])
				}
				if !sameHookJSON(got["operatorEvent"], []interface{}{operator}) {
					t.Fatalf("teardown changed the operator handler: %v", got["operatorEvent"])
				}
			})
		}
	}
}

func TestCopilotWindowsUnexpectedLegacyHandlersConverge(t *testing.T) {
	commands := map[string]string{
		"old-adapter": `& 'C:\Old\hooks\copilot-hook.ps1' -Event 'myEvent'`,
		"old-direct":  `& 'C:\Old\DefenseClaw\defenseclaw-hook.exe' hook --connector copilot`,
		"old-process": `Start-Process -FilePath 'C:\Old\DefenseClaw\defenseclaw-hook.exe' -ArgumentList 'hook --connector copilot' -Wait`,
		"old-argv":    `Start-Process -FilePath 'C:\Old\DefenseClaw\defenseclaw-hook.exe' -ArgumentList 'hook','--connector','copilot' -Wait`,
	}
	for name, command := range commands {
		for _, shape := range []string{"list", "mapping", "nested", "nested-powershell"} {
			t.Run(name+"/"+shape, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "defenseclaw.json")
				script := windowsCopilotPowerShellAdapterCommand(filepath.Join(root, "hooks", "copilot-hook.sh"))
				operator := map[string]interface{}{"type": "command", "powershell": "Write-Output operator"}
				inject := func() {
					t.Helper()
					if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, "windows"); err != nil {
						t.Fatal(err)
					}
					cfg := decodeHookFileForTest(t, path)
					hooks := cfg["hooks"].(map[string]interface{})
					owned := map[string]interface{}{"type": "command", "powershell": command}
					switch shape {
					case "list":
						hooks["extraEvent"] = []interface{}{owned, operator}
					case "mapping":
						hooks["extraEvent"] = owned
					case "nested":
						hooks["extraEvent"] = map[string]interface{}{"handlers": []interface{}{owned}}
					case "nested-powershell":
						hooks["extraEvent"] = map[string]interface{}{"powershell": map[string]interface{}{"handlers": []interface{}{owned}}}
					}
					hooks["operatorEvent"] = []interface{}{operator}
					if err := writeJSONObject(path, cfg); err != nil {
						t.Fatal(err)
					}
				}
				inject()
				if !copilotUnexpectedEventOwnsHook(decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})["extraEvent"], script) {
					t.Fatal("Doctor's stale PowerShell handler is not claimed by Setup")
				}
				if err := patchCopilotHooksForOS(path, script, copilotCurrentHookEvents, "windows"); err != nil {
					t.Fatal(err)
				}
				got := decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})
				if copilotUnexpectedEventOwnsHook(got["extraEvent"], script) || !sameHookJSON(got["operatorEvent"], []interface{}{operator}) {
					t.Fatalf("Setup did not repair the stale handler and keep the operator: %v", got)
				}
				if shape == "list" && !sameHookJSON(got["extraEvent"], []interface{}{operator}) {
					t.Fatalf("Setup removed the neighboring operator handler: %v", got)
				}
				inject()
				if err := removeCopilotHookReferencesProfile(path, false, script); err != nil {
					t.Fatal(err)
				}
				got = decodeHookFileForTest(t, path)["hooks"].(map[string]interface{})
				if copilotUnexpectedEventOwnsHook(got["extraEvent"], script) || !sameHookJSON(got["operatorEvent"], []interface{}{operator}) {
					t.Fatalf("teardown left the stale handler or changed the operator: %v", got)
				}
				if shape == "list" && !sameHookJSON(got["extraEvent"], []interface{}{operator}) {
					t.Fatalf("teardown removed the neighboring operator handler: %v", got)
				}
			})
		}
	}
}
