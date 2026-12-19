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

//go:build !windows

package connector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"text/template"
)

// hostHookGoldenPath pins the exact bytes and modes the host hook writers lay
// down. The sandbox variants share these templates, so every template change
// must leave this manifest untouched unless the host output is meant to move.
// Regenerate deliberately with DEFENSECLAW_UPDATE_GOLDEN=1.
const hostHookGoldenPath = "testdata/hook_render_host.golden.json"

type hostHookGoldenFile struct {
	Mode   string `json:"mode"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

type hostHookGoldenCase struct {
	name  string
	write func(t *testing.T, dir string)
}

func hostHookGoldenCases() []hostHookGoldenCase {
	const apiAddr = "127.0.0.1:18970"
	const token = "golden-token-0123456789abcdef"
	var cases []hostHookGoldenCase
	add := func(name string, write func(t *testing.T, dir string)) {
		cases = append(cases, hostHookGoldenCase{name: name, write: write})
	}

	// Every connector-owned lifecycle script with the setup-time options that
	// change template data: fail mode, managed mode and scoped tokens.
	connectors := make([]string, 0, len(connectorHookScripts))
	for name := range connectorHookScripts {
		connectors = append(connectors, name)
	}
	sort.Strings(connectors)
	type variant struct {
		managed, scoped bool
		failMode        string
	}
	fullMatrix := []variant{}
	for _, managed := range []bool{false, true} {
		for _, scoped := range []bool{true, false} {
			for _, failMode := range []string{"closed", "open"} {
				fullMatrix = append(fullMatrix, variant{managed, scoped, failMode})
			}
		}
	}
	// The sandbox render shares the claudecode, codex and inspect templates,
	// so those take the full option matrix; the remaining connectors pin the
	// two production shapes (user setup and guardian-managed).
	reduced := []variant{{false, true, "closed"}, {true, true, "open"}}
	for _, name := range connectors {
		extras := connectorHookScripts[name]
		variants := reduced
		if name == "claudecode" || name == "codex" {
			variants = fullMatrix
		}
		for _, v := range variants {
			name, extras, v := name, extras, v
			label := name + "/managed=" + boolLabel(v.managed) + "/scoped=" + boolLabel(v.scoped) + "/fail=" + v.failMode
			add(label, func(t *testing.T, dir string) {
				if err := writeHookScriptsCommonWithOptions(dir, apiAddr, token, v.failMode, extras, v.managed, name, v.scoped); err != nil {
					t.Fatalf("write %s: %v", label, err)
				}
			})
		}
	}

	// Generic-only and legacy all-script writers.
	add("generic/common", func(t *testing.T, dir string) {
		if err := writeHookScriptsCommon(dir, apiAddr, token, nil); err != nil {
			t.Fatal(err)
		}
	})
	add("legacy/all-scripts", func(t *testing.T, dir string) {
		if err := WriteHookScriptsWithToken(dir, apiAddr, token); err != nil {
			t.Fatal(err)
		}
	})
	add("legacy/all-scripts-no-token", func(t *testing.T, dir string) {
		if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18999", ""); err != nil {
			t.Fatal(err)
		}
	})
	add("helpers/unmanaged", func(t *testing.T, dir string) {
		if err := writeHookHelpersForMode(dir, false); err != nil {
			t.Fatal(err)
		}
	})
	add("helpers/managed", func(t *testing.T, dir string) {
		if err := writeHookHelpersForMode(dir, true); err != nil {
			t.Fatal(err)
		}
	})

	// The plugin bridges setupPluginArtifact renders into an agent's plugin
	// directory. They share their templates with the OpenShell sandbox
	// variants, so every host setup shape is pinned here too.
	for _, asset := range []string{"opencode-plugin.js", "amp-plugin.ts"} {
		for _, v := range []struct {
			managed  bool
			failMode string
		}{{false, "closed"}, {false, "open"}, {true, "closed"}, {true, "open"}} {
			asset, v := asset, v
			label := "plugin/" + asset + "/managed=" + boolLabel(v.managed) + "/fail=" + v.failMode
			add(label, func(t *testing.T, dir string) {
				body, err := renderHookTemplate(asset, templateData{
					APIAddr:     apiAddr,
					TokenFileJS: javaScriptStringContent("/home/golden/.defenseclaw/hooks/.hook-golden.token"),
					FailMode:    v.failMode,
					Managed:     v.managed,
				})
				if err != nil {
					t.Fatalf("render %s: %v", label, err)
				}
				if err := os.WriteFile(filepath.Join(dir, asset), body, 0o600); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	return cases
}

func boolLabel(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func snapshotHookDir(t *testing.T, dir string) map[string]hostHookGoldenFile {
	t.Helper()
	out := map[string]hostHookGoldenFile{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// A per-user shell hook names the data directory it was written
		// into (HookHomeSH); the test's temporary folder stands for the
		// golden one.
		data = bytes.ReplaceAll(data, []byte(shellSingleQuote(filepath.Dir(dir))), []byte("'/home/golden/.defenseclaw'"))
		// The per-user .gateway-helper record names the gateway under the
		// home of the account that runs the test; /home/golden stands for
		// it, so the golden does not depend on that account.
		if home := userHomeDir(); filepath.IsAbs(home) {
			data = bytes.ReplaceAll(data, []byte(filepath.Join(home, ".local", "bin")+"/"), []byte("/home/golden/.local/bin/"))
		}
		sum := sha256.Sum256(data)
		out[filepath.ToSlash(rel)] = hostHookGoldenFile{
			Mode:   info.Mode().Perm().String(),
			Size:   len(data),
			SHA256: hex.EncodeToString(sum[:]),
		}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	return out
}

// TestHostHookScriptBytesGolden proves that the host hook writers keep
// producing byte-identical scripts, helpers and sidecars.
func TestHostHookScriptBytesGolden(t *testing.T) {
	// The per-user config and install-home records follow the config file of
	// the account that runs the test; a temporary home with no DefenseClaw
	// config keeps them out, so the golden does not depend on that account.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DEFENSECLAW_CONFIG", "")
	t.Setenv("DEFENSECLAW_HOME", "")
	got := map[string]map[string]hostHookGoldenFile{}
	for _, tc := range hostHookGoldenCases() {
		dir := t.TempDir()
		tc.write(t, dir)
		got[tc.name] = snapshotHookDir(t, dir)
	}
	encoded, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if os.Getenv("DEFENSECLAW_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(hostHookGoldenPath, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(hostHookGoldenPath)
	if err != nil {
		t.Fatalf("read golden (regenerate with DEFENSECLAW_UPDATE_GOLDEN=1): %v", err)
	}
	if bytes.Equal(want, encoded) {
		return
	}
	var wantCases map[string]map[string]hostHookGoldenFile
	if err := json.Unmarshal(want, &wantCases); err != nil {
		t.Fatalf("parse golden: %v", err)
	}
	var diffs []string
	for name, files := range got {
		for file, entry := range files {
			if wantCases[name][file] != entry {
				diffs = append(diffs, name+" "+file)
			}
		}
		for file := range wantCases[name] {
			if _, ok := files[file]; !ok {
				diffs = append(diffs, name+" "+file+" (missing)")
			}
		}
	}
	for name := range wantCases {
		if _, ok := got[name]; !ok {
			diffs = append(diffs, name+" (case missing)")
		}
	}
	sort.Strings(diffs)
	if len(diffs) > 20 {
		diffs = append(diffs[:20], "...")
	}
	t.Fatalf("host hook output drifted from %s:\n  %s", hostHookGoldenPath, strings.Join(diffs, "\n  "))
}

func TestClaudeManagedHookCarriesWriteProofOutsideSecureClient(t *testing.T) {
	for _, tc := range []struct {
		name         string
		managed      bool
		secureClient bool
		want         bool
	}{
		{"managed", true, false, true},
		{"per-user", false, false, false},
		{"secure-client", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := renderHookTemplate("claude-code-hook.sh", templateData{
				Managed: tc.managed, SecureClient: tc.secureClient,
			})
			if err != nil {
				t.Fatal(err)
			}
			command := bytes.Contains(body, []byte("hook resolve-writes"))
			header := bytes.Contains(body, []byte("X-DefenseClaw-Resolved-Writes:"))
			sent := bytes.Contains(body, []byte("RESOLVED_HEADER_ARGS[@]"))
			if command != tc.want || header != tc.want || sent != tc.want {
				t.Fatalf("managed write proof command=%v header=%v sent=%v, want %v", command, header, sent, tc.want)
			}
		})
	}
}

// bridgeHostTemplateDir holds each plugin bridge's host template: the
// template with its OpenShell sandbox branches resolved to the host ones
// and the values setup renders left as placeholders. The Python plugin
// scanner fingerprints installed bridges against these bytes
// (_BRIDGE_TEMPLATE_DIGESTS in
// cli/defenseclaw/scanner/plugin_scanner/self_identity.py), and its tests
// read them because they cannot run the Go template.
const bridgeHostTemplateDir = "testdata/bridge_host"

// bridgeHostTemplateFields are the values setup renders into a plugin
// bridge; the host template keeps each as its {{.Field}} placeholder.
var bridgeHostTemplateFields = []string{
	"APIAddr", "TokenFileJS", "FailMode", "HookSocketJS", "ServiceUID",
	"ForeignHookGuardJS", "InstallMarkerJS", "ListenerProofJS", "WindowsPowerShellJS",
	"LifecycleMarkerJS", "EmergencyLatchJS", "GatewayBinaryJS",
}

// renderBridgeHostTemplate resolves a bridge template's sandbox branches to
// the host ones and leaves bridgeHostTemplateFields as placeholders. It
// renders from a map because some fields (ServiceUID) are not strings in
// templateData; a field missing from the list fails the render.
func renderBridgeHostTemplate(asset string, managed bool) ([]byte, error) {
	content, err := hookFS.ReadFile("hooks/" + asset)
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New(asset).Option("missingkey=error").Parse(string(content))
	if err != nil {
		return nil, err
	}
	data := map[string]any{"Sandbox": false, "Managed": managed, "SecureClient": false, "ManagedOutageClosed": managed}
	for _, field := range bridgeHostTemplateFields {
		data[field] = "{{." + field + "}}"
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return nil, err
	}
	if !managed {
		return out.Bytes(), nil
	}
	// The scanner normalizes this rendered field before hashing. Keep its
	// canonical placeholder in both host template variants.
	line := `DC_FAIL_MODE = "closed"`
	if asset == "amp-plugin.ts" {
		line = `DC_FAIL_MODE: string = "closed"`
	}
	canonical := strings.Replace(line, `"closed"`, `"{{.FailMode}}"`, 1)
	if strings.Count(out.String(), line) != 1 {
		return nil, fmt.Errorf("managed bridge %s has no unique fail mode", asset)
	}
	return []byte(strings.Replace(out.String(), line, canonical, 1)), nil
}

func TestBridgeHostTemplatesGolden(t *testing.T) {
	for _, asset := range []string{"opencode-plugin.js", "amp-plugin.ts"} {
		for _, managed := range []bool{false, true} {
			got, err := renderBridgeHostTemplate(asset, managed)
			if err != nil {
				t.Fatalf("render %s managed=%v: %v", asset, managed, err)
			}
			name := asset
			if managed {
				name = strings.TrimSuffix(asset, filepath.Ext(asset)) + "-managed" + filepath.Ext(asset)
			}
			path := filepath.Join(bridgeHostTemplateDir, name)
			if os.Getenv("DEFENSECLAW_UPDATE_GOLDEN") == "1" {
				if err := os.MkdirAll(bridgeHostTemplateDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s (regenerate with DEFENSECLAW_UPDATE_GOLDEN=1): %v", path, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s is out of date: regenerate it with DEFENSECLAW_UPDATE_GOLDEN=1 and update "+
					"_BRIDGE_TEMPLATE_DIGESTS in cli/defenseclaw/scanner/plugin_scanner/self_identity.py", path)
			}
		}
	}
}

func TestManagedBridgeTemplatesCloseOpenRender(t *testing.T) {
	for _, asset := range []string{"opencode-plugin.js", "amp-plugin.ts"} {
		for _, tc := range []struct {
			managed, secureClient bool
			wantClosed            bool
		}{{true, false, true}, {false, false, true}, {true, true, false}} {
			body, err := renderHookTemplate(asset, templateData{FailMode: "open", Managed: tc.managed, SecureClient: tc.secureClient})
			if err != nil {
				t.Fatal(err)
			}
			closed := bytes.Contains(body, []byte(`DC_FAIL_MODE = "closed"`)) ||
				bytes.Contains(body, []byte(`DC_FAIL_MODE: string = "closed"`))
			if closed != tc.wantClosed {
				t.Errorf("%s managed=%v secureClient=%v closed=%v", asset, tc.managed, tc.secureClient, closed)
			}
		}
	}
}

func TestManagedCopilotShellClosesWhenUnavailable(t *testing.T) {
	sh, err := renderHookTemplate("copilot-hook.sh", templateData{Managed: true, FailMode: "open", TokenFile: ".token"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "copilot-hook.sh")
	if err := os.WriteFile(path, sh, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ event, nativeDeny string }{
		{"preToolUse", `"permissionDecision":"deny"`},
		{"permissionRequest", `"behavior":"deny"`},
	} {
		cmd := exec.Command("bash", path, "--event", tc.event)
		output, err := cmd.Output()
		if err != nil || !bytes.Contains(output, []byte(tc.nativeDeny)) {
			t.Fatalf("managed Copilot shell %s missing-helper result: %q, %v", tc.event, output, err)
		}
	}
}
