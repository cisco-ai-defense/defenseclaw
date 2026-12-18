// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestManagedPluginsFailClosedOnEmergencyLatchEvenWhenInstallMarkerAbsent(t *testing.T) {
	root := testenv.PrivateTempDir(t)
	latchPath := filepath.Join(root, "emergency-stop-latch")
	rawEngaged, err := latch.Render(1, []latch.Entry{
		{ExpiresAtUnix: 0, ScopeKind: latch.ScopeConnectors, Connectors: []string{"opencode", "amp"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(latchPath, rawEngaged, 0o644); err != nil {
		t.Fatal(err)
	}
	rawOther, err := latch.Render(2, []latch.Entry{
		{ExpiresAtUnix: 0, ScopeKind: latch.ScopeConnectors, Connectors: []string{"claudecode"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DC_TEST_LATCH_OTHER", string(rawOther))
	missingInstallMarker := filepath.Join(root, "removed-install-marker")

	// Start a server and immediately close it so requests experience a transport outage.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	// OpenCode: outage + missing install marker + matching emergency latch MUST block with emergency-stop text.
	openCode := openCodePluginTestData(t, dead)
	openCode.APIAddr = strings.TrimPrefix(deadURL, "http://")
	openCode.Managed = true
	openCode.InstallMarkerJS = javaScriptStringContent(missingInstallMarker)
	openCode.EmergencyLatchJS = javaScriptStringContent(latchPath)
	openCode.ListenerProofJS = "1"
	t.Setenv("DC_TEST_LATCH", latchPath)
	lines := runNodeHarness(t, `
import { pathToFileURL } from "node:url";
import { writeFile, unlink } from "node:fs/promises";
const loaded = await import(pathToFileURL(process.argv[1]).href);
const plugin = await fixtureBridge(loaded, { directory: "", client: {} });
await plugin.config({ plugin_origins: [{ spec: pathToFileURL(process.argv[1]).href }], mcp: {} });
try {
  await plugin["tool.execute.before"]({ tool: "bash", sessionID: "S", messageID: "M", callID: "C1" }, { args: { command: "echo hi" } });
  console.log("ALLOW-ENGAGED");
} catch (error) {
  console.log("BLOCK-ENGAGED:" + String(error.message || error));
}
await writeFile(process.env.DC_TEST_LATCH, process.env.DC_TEST_LATCH_OTHER);
try {
  await plugin["tool.execute.before"]({ tool: "bash", sessionID: "S", messageID: "M", callID: "C2" }, { args: { command: "echo hi" } });
  console.log("ALLOW-OTHER-CONNECTOR");
} catch (error) {
  console.log("BLOCK-OTHER:" + String(error.message || error));
}
await unlink(process.env.DC_TEST_LATCH);
`, latchOwnerIs(t, writeRenderedPlugin(t, "opencode-plugin.js", "defenseclaw.mjs", openCode), os.Getuid()))
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "BLOCK-ENGAGED:") || !strings.Contains(lines[0], "emergency stop is active") {
		t.Fatalf("OpenCode emergency latch engaged result = %q", lines)
	}
	if lines[1] != "ALLOW-OTHER-CONNECTOR" {
		t.Fatalf("OpenCode non-matching connector latch result = %q, want ALLOW-OTHER-CONNECTOR", lines[1])
	}

	// Re-engage for Amp with scoped entry.
	rawScoped, err := latch.Render(3, []latch.Entry{
		{ExpiresAtUnix: 0, ScopeKind: latch.ScopeScoped},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(latchPath, rawScoped, 0o644); err != nil {
		t.Fatal(err)
	}
	ampToken := filepath.Join(root, ".hook-amp.token")
	if err := os.WriteFile(ampToken, []byte(strings.Repeat("a", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	amp := templateData{
		APIAddr:          strings.TrimPrefix(deadURL, "http://"),
		TokenFileJS:      javaScriptStringContent(ampToken),
		InstallMarkerJS:  javaScriptStringContent(missingInstallMarker),
		EmergencyLatchJS: javaScriptStringContent(latchPath),
		ListenerProofJS:  "1",
		FailMode:         "closed",
		Managed:          true,
	}
	lines = runNodeHarness(t, `
import { pathToFileURL } from "node:url";
import { readFile, unlink } from "node:fs/promises";
globalThis.Bun = { file: (path) => ({ slice: () => ({ text: () => readFile(path, "utf8") }) }) };
const loaded = await import(pathToFileURL(process.argv[1]).href);
const handlers = {};
loaded.default({
  system: { workspaceRoot: "", executor: { kind: "" }, user: {} },
  helpers: { filePathFromURI: (uri) => uri, isPluginUINotAvailableError: () => true },
  on: (event, handler) => { handlers[event] = handler; },
  activeThread: { current: null },
  ui: { notify: async () => {} },
});
const blocked = await handlers["tool.call"]({ thread: { id: "T" }, toolUseID: "C1", tool: "Bash", input: {} }, {});
console.log("ENGAGED:" + blocked.action + ":" + (blocked.message || ""));
await unlink(process.env.DC_TEST_LATCH);
const released = await handlers["tool.call"]({ thread: { id: "T" }, toolUseID: "C2", tool: "Bash", input: {} }, {});
console.log("RELEASED:" + released.action);
`, latchOwnerIs(t, writeRenderedPlugin(t, "amp-plugin.ts", "defenseclaw.mts", amp), os.Getuid()))
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "ENGAGED:reject-and-continue:") || !strings.Contains(lines[0], "emergency stop is active") {
		t.Fatalf("Amp emergency latch engaged result = %q", lines)
	}
	if lines[1] != "RELEASED:allow" {
		t.Fatalf("Amp emergency latch released result = %q, want RELEASED:allow", lines[1])
	}
}

// latchOwnerIs rewrites the rendered plugin at path so the managed latch's
// trusted owner is uid instead of root: an unprivileged test cannot write a
// root-owned latch. The rendered check must name root exactly once.
func latchOwnerIs(t *testing.T, path string, uid int) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const rootOwned = "info.uid !== 0 || (info.mode & 0o022)"
	if n := strings.Count(string(body), rootOwned); n != 1 {
		t.Fatalf("%s names the root-owned latch check %d times, want 1", path, n)
	}
	body = []byte(strings.Replace(string(body), rootOwned, fmt.Sprintf("info.uid !== %d || (info.mode & 0o022)", uid), 1))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A latch that root does not own is untrusted and fails closed, even one
// that names only another connector: the native hook (latch.ReadFile with
// RequireTrustedOwner) and both managed plugins agree.
func TestManagedPluginsFailClosedOnLatchNotOwnedByRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test writes the latch as its own, non-root account")
	}
	root := testenv.PrivateTempDir(t)
	latchPath := filepath.Join(root, "emergency-stop-latch")
	raw, err := latch.Render(1, []latch.Entry{{ExpiresAtUnix: 0, ScopeKind: latch.ScopeConnectors, Connectors: []string{"claudecode"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(latchPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	missingInstallMarker := filepath.Join(root, "removed-install-marker")
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	openCode := openCodePluginTestData(t, dead)
	openCode.APIAddr = strings.TrimPrefix(deadURL, "http://")
	openCode.Managed = true
	openCode.InstallMarkerJS = javaScriptStringContent(missingInstallMarker)
	openCode.EmergencyLatchJS = javaScriptStringContent(latchPath)
	openCode.ListenerProofJS = "1"
	lines := runNodeHarness(t, `
import { pathToFileURL } from "node:url";
const loaded = await import(pathToFileURL(process.argv[1]).href);
const plugin = await fixtureBridge(loaded, { directory: "", client: {} });
await plugin.config({ plugin_origins: [{ spec: pathToFileURL(process.argv[1]).href }], mcp: {} });
try {
  await plugin["tool.execute.before"]({ tool: "bash", sessionID: "S", messageID: "M", callID: "C1" }, { args: { command: "echo hi" } });
  console.log("ALLOW");
} catch (error) {
  console.log("BLOCK:" + String(error.message || error));
}
`, writeRenderedPlugin(t, "opencode-plugin.js", "defenseclaw.mjs", openCode))
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "BLOCK:") || !strings.Contains(lines[0], "emergency stop is active") {
		t.Fatalf("OpenCode with a latch not owned by root = %q, want an emergency-stop block", lines)
	}

	ampToken := filepath.Join(root, ".hook-amp.token")
	if err := os.WriteFile(ampToken, []byte(strings.Repeat("a", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	amp := templateData{
		APIAddr:          strings.TrimPrefix(deadURL, "http://"),
		TokenFileJS:      javaScriptStringContent(ampToken),
		InstallMarkerJS:  javaScriptStringContent(missingInstallMarker),
		EmergencyLatchJS: javaScriptStringContent(latchPath),
		ListenerProofJS:  "1",
		FailMode:         "closed",
		Managed:          true,
	}
	lines = runNodeHarness(t, `
import { pathToFileURL } from "node:url";
import { readFile } from "node:fs/promises";
globalThis.Bun = { file: (path) => ({ slice: () => ({ text: () => readFile(path, "utf8") }) }) };
const loaded = await import(pathToFileURL(process.argv[1]).href);
const handlers = {};
loaded.default({
  system: { workspaceRoot: "", executor: { kind: "" }, user: {} },
  helpers: { filePathFromURI: (uri) => uri, isPluginUINotAvailableError: () => true },
  on: (event, handler) => { handlers[event] = handler; },
  activeThread: { current: null },
  ui: { notify: async () => {} },
});
const blocked = await handlers["tool.call"]({ thread: { id: "T" }, toolUseID: "C1", tool: "Bash", input: {} }, {});
console.log("RESULT:" + blocked.action + ":" + (blocked.message || ""));
`, writeRenderedPlugin(t, "amp-plugin.ts", "defenseclaw.mts", amp))
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "RESULT:reject-and-continue:") || !strings.Contains(lines[0], "emergency stop is active") {
		t.Fatalf("Amp with a latch not owned by root = %q, want an emergency-stop reject", lines)
	}
}

func TestManagedPluginEmergencyLatchIsTheNativeLatch(t *testing.T) {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		t.Fatal(err)
	}
	got := managedPluginEmergencyLatch(SetupOpts{
		ManagedEnterprise:      true,
		ManagedHookSocket:      layout.HookSocketPath,
		ForeignHookGuardBinary: filepath.Join(layout.BinDir, "defenseclaw-hook"),
	})
	if got != layout.EmergencyStopLatchPath {
		t.Fatalf("managed plugin emergency latch = %q, want %q", got, layout.EmergencyStopLatchPath)
	}
	// Secure Client (no ForeignHookGuardBinary) must NOT receive an emergency latch path.
	if sc := managedPluginEmergencyLatch(SetupOpts{
		ManagedEnterprise: true,
		ManagedHookSocket: layout.HookSocketPath,
	}); sc != "" {
		t.Fatalf("Secure Client plugin gained an emergency latch: %q", sc)
	}
	if oss := managedPluginEmergencyLatch(SetupOpts{ManagedHookSocket: layout.HookSocketPath}); oss != "" {
		t.Fatalf("per-user plugin gained a managed emergency latch: %q", oss)
	}
}
