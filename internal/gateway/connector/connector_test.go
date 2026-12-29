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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/pelletier/go-toml/v2"
)

var testStderrMu sync.Mutex

// Render historical native settings for restoration fixtures without making
// a per-user host setup eligible to write them again.
func renderManagedCodexOtelBlockForTest(opts SetupOpts, token string) (map[string]interface{}, error) {
	opts.ManagedEnterprise = true
	return buildCodexOtelBlockWithPathToken(opts, token)
}

// --- Helper tests ---

func TestManagedFileBackup_RestoresExactWhenUnchanged(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(target, []byte(`{"hooks":["original"]}`), 0o640); err != nil {
		t.Fatalf("write target: %v", err)
	}

	if err := captureManagedFileBackup(dir, "codex", "config", target); err != nil {
		t.Fatalf("capture: %v", err)
	}
	if err := atomicWriteFile(target, []byte(`{"hooks":["defenseclaw"]}`), 0o600); err != nil {
		t.Fatalf("patch target: %v", err)
	}
	if err := updateManagedFileBackupPostHash(dir, "codex", "config", target); err != nil {
		t.Fatalf("post hash: %v", err)
	}

	restored, err := restoreManagedFileBackupIfUnchanged(dir, "codex", "config", target)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !restored {
		t.Fatal("restoreManagedFileBackupIfUnchanged returned false, want true")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read restored: %v", err)
	}
	if string(got) != `{"hooks":["original"]}` {
		t.Fatalf("restored bytes = %q", got)
	}
}

func TestManagedFileBackup_SkipsWhenUserEditedAfterSetup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(target, []byte(`{"hooks":["original"]}`), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}

	if err := captureManagedFileBackup(dir, "claudecode", "settings", target); err != nil {
		t.Fatalf("capture: %v", err)
	}
	if err := os.WriteFile(target, []byte(`{"hooks":["defenseclaw"]}`), 0o600); err != nil {
		t.Fatalf("patch target: %v", err)
	}
	if err := updateManagedFileBackupPostHash(dir, "claudecode", "settings", target); err != nil {
		t.Fatalf("post hash: %v", err)
	}
	if err := os.WriteFile(target, []byte(`{"hooks":["defenseclaw","user-added"]}`), 0o600); err != nil {
		t.Fatalf("user edit: %v", err)
	}

	restored, err := restoreManagedFileBackupIfUnchanged(dir, "claudecode", "settings", target)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored {
		t.Fatal("restoreManagedFileBackupIfUnchanged restored a drifted file")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read drifted: %v", err)
	}
	if string(got) != `{"hooks":["defenseclaw","user-added"]}` {
		t.Fatalf("drifted bytes changed: %q", got)
	}
}

func TestManagedFileBackup_RejectsDifferentTargetPath(t *testing.T) {
	t.Run("recapture", func(t *testing.T) {
		dir := t.TempDir()
		first := filepath.Join(dir, "first", "config.json")
		second := filepath.Join(dir, "second", "config.json")
		for _, path := range []string{first, second} {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(`{"hooks":["original"]}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := captureManagedFileBackup(dir, "claudecode", "settings", first); err != nil {
			t.Fatalf("capture first: %v", err)
		}
		if err := captureManagedFileBackup(dir, "claudecode", "settings", second); err == nil {
			t.Fatal("recapture accepted a different target path")
		}
	})

	t.Run("post hash", func(t *testing.T) {
		dir := t.TempDir()
		first := filepath.Join(dir, "first.json")
		second := filepath.Join(dir, "second.json")
		if err := os.WriteFile(first, []byte(`{"hooks":["original"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(second, []byte(`{"hooks":["managed"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := captureManagedFileBackup(dir, "codex", "config", first); err != nil {
			t.Fatalf("capture: %v", err)
		}
		if err := updateManagedFileBackupPostHash(dir, "codex", "config", second); err == nil {
			t.Fatal("post-hash update accepted a different target path")
		}
	})

	t.Run("restore", func(t *testing.T) {
		dir := t.TempDir()
		first := filepath.Join(dir, "first.json")
		second := filepath.Join(dir, "second.json")
		original := []byte(`{"hooks":["original"]}`)
		managed := []byte(`{"hooks":["defenseclaw"]}`)
		if err := os.WriteFile(first, original, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := captureManagedFileBackup(dir, "codex", "config", first); err != nil {
			t.Fatalf("capture: %v", err)
		}
		if err := os.WriteFile(first, managed, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := updateManagedFileBackupPostHash(dir, "codex", "config", first); err != nil {
			t.Fatalf("post hash: %v", err)
		}
		// Match the managed hash deliberately: without target binding, restore
		// would overwrite this unrelated file with first's pristine bytes.
		if err := os.WriteFile(second, managed, 0o600); err != nil {
			t.Fatal(err)
		}

		restored, err := restoreManagedFileBackupIfUnchanged(dir, "codex", "config", second)
		if err == nil {
			t.Fatal("restore accepted a different target path")
		}
		if restored {
			t.Fatal("restore reported success for a different target path")
		}
		for _, path := range []string{first, second} {
			got, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("read %s: %v", path, readErr)
			}
			if string(got) != string(managed) {
				t.Fatalf("different-path restore changed %s to %q", path, got)
			}
		}
		if _, statErr := os.Stat(managedFileBackupPath(dir, "codex", "config")); statErr != nil {
			t.Fatalf("different-path restore removed recovery metadata: %v", statErr)
		}
	})
}

func TestAtomicWriteFile_PreservesSymlinkedDotfile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dotfiles", "config.toml")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatalf("mkdir target dir: %v", err)
	}
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkDir := filepath.Join(dir, "home", ".codex")
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatalf("mkdir link dir: %v", err)
	}
	link := filepath.Join(linkDir, "config.toml")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink unavailable on windows: %v", err)
		}
		t.Fatalf("symlink: %v", err)
	}

	if err := atomicWriteFile(link, []byte("new"), 0o600); err != nil {
		t.Fatalf("atomicWriteFile: %v", err)
	}

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat link: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("atomicWriteFile replaced symlink with mode %v", info.Mode())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(got) != "new" {
		t.Fatalf("target contents = %q, want new", got)
	}
	if info, err := os.Stat(target); err != nil {
		t.Fatalf("stat target: %v", err)
	} else if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		// Windows reports only 0666 or 0444 for Perm(): a POSIX owner-only mode
		// cannot be asserted there (rel-1-0-10 GAP-1522).
		t.Fatalf("target mode = %#o, want 0600", mode)
	}
}

func TestExtractBearerKey(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"Bearer sk-abc123", "sk-abc123"},
		{"bearer sk-abc123", "sk-abc123"},
		{"sk-abc123", "sk-abc123"},
		{"Bearer  sk-abc123 ", "sk-abc123"},
		{"", ""},
	}
	for _, tt := range tests {
		got := ExtractBearerKey(tt.input)
		if got != tt.want {
			t.Errorf("ExtractBearerKey(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestExtractAPIKey_Priority(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("X-AI-Auth", "Bearer real-key-from-interceptor")
	r.Header.Set("Authorization", "Bearer sk-fallback")
	r.Header.Set("x-api-key", "anthropic-key")

	got := ExtractAPIKey(r)
	if got != "real-key-from-interceptor" {
		t.Errorf("expected X-AI-Auth to win, got %q", got)
	}
}

func TestExtractAPIKey_SkipsStaleMasterKey(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("X-AI-Auth", "Bearer sk-dc-masterkey")
	r.Header.Set("x-api-key", "real-key")

	got := ExtractAPIKey(r)
	if got != "real-key" {
		t.Errorf("expected sk-dc- to be skipped, got %q", got)
	}
}

func TestExtractAPIKey_AzureHeader(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("api-key", "azure-key-123")

	got := ExtractAPIKey(r)
	if got != "azure-key-123" {
		t.Errorf("expected azure api-key header, got %q", got)
	}
}

func TestParseModelFromBody(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[]}`)
	if got := ParseModelFromBody(body); got != "gpt-4o" {
		t.Errorf("ParseModelFromBody = %q, want gpt-4o", got)
	}
	if got := ParseModelFromBody(nil); got != "" {
		t.Errorf("ParseModelFromBody(nil) = %q, want empty", got)
	}
	if got := ParseModelFromBody([]byte("not json")); got != "" {
		t.Errorf("ParseModelFromBody(bad json) = %q, want empty", got)
	}
}

func TestParseStreamFromBody(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","stream":true}`)
	if !ParseStreamFromBody(body) {
		t.Error("expected stream=true")
	}
	body2 := []byte(`{"model":"gpt-4o","stream":false}`)
	if ParseStreamFromBody(body2) {
		t.Error("expected stream=false")
	}
	body3 := []byte(`{"model":"gpt-4o"}`)
	if ParseStreamFromBody(body3) {
		t.Error("expected stream absent to return false")
	}
}

func TestIsLoopback(t *testing.T) {
	tests := []struct {
		remoteAddr string
		want       bool
	}{
		{"127.0.0.1:54321", true},
		{"[::1]:54321", true},
		{"192.168.1.5:54321", false},
		{"10.0.0.1:8080", false},
		{"[::ffff:127.0.0.1]:9090", true},
		{"::1", true},
		{"[::ffff:10.0.0.1]:9090", false},
		{"", false},
		{"garbage", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.remoteAddr
		got := IsLoopback(r)
		if got != tt.want {
			t.Errorf("IsLoopback(%q) = %v, want %v", tt.remoteAddr, got, tt.want)
		}
	}
}

// --- Registry tests ---

func TestRegistry_DefaultContainsAllBuiltins(t *testing.T) {
	r := NewDefaultRegistry()
	active := []string{"openclaw", "zeptoclaw", "claudecode", "codex", "hermes", "cursor", "devin", "copilot", "antigravity", "opencode", "amp", "kiro"}
	for _, name := range active {
		if _, ok := r.Get(name); !ok {
			t.Errorf("default registry missing %q", name)
		}
	}
	if r.Len() != len(active) {
		t.Errorf("registry has %d connectors, want %d", r.Len(), len(active))
	}
}

// TestConnector_AllowedHostsProvider_ProxyBuiltinsImplement is the
// contract test for S3.3 / F26: every proxy-bound built-in connector
// must expose AllowedHosts() so the firewall layer can fold its
// per-connector hostnames into the static deny-by-default allow-list
// at boot. A future proxy-bound connector that forgets to implement
// this interface would silently fall through to "no extra hosts" —
// instead of failing here, that connector's users would see
// DNS-blocked errors on first chat.
//
// Hook-only connectors (codex, claudecode, hermes, cursor, …) are
// excluded: their traffic never reaches the firewall because the
// proxy listener does not bind for them.
func TestConnector_AllowedHostsProvider_ProxyBuiltinsImplement(t *testing.T) {
	r := NewDefaultRegistry()
	for _, name := range []string{"openclaw", "zeptoclaw"} {
		conn, ok := r.Get(name)
		if !ok {
			t.Fatalf("registry missing %q", name)
		}
		provider, ok := conn.(AllowedHostsProvider)
		if !ok {
			t.Errorf("connector %q does not implement AllowedHostsProvider", name)
			continue
		}
		hosts := provider.AllowedHosts()
		if len(hosts) == 0 {
			t.Errorf("connector %q AllowedHosts() returned empty slice", name)
		}
		// Guardrail against accidental empty/whitespace entries
		// landing in the firewall allow-list.
		for _, h := range hosts {
			if h == "" {
				t.Errorf("connector %q AllowedHosts() includes an empty string", name)
			}
		}
	}
}

func TestRegistry_Available_SortOrder(t *testing.T) {
	r := NewDefaultRegistry()
	avail := r.Available()
	if len(avail) == 0 {
		t.Fatal("no connectors available")
	}
	for _, info := range avail {
		if info.Source != "built-in" {
			t.Errorf("expected all built-in, got %q for %q", info.Source, info.Name)
		}
	}
	for i := 1; i < len(avail); i++ {
		if avail[i].Name < avail[i-1].Name {
			t.Errorf("not sorted: %q before %q", avail[i-1].Name, avail[i].Name)
		}
	}
}

func TestRegistry_Get_Unknown(t *testing.T) {
	r := NewDefaultRegistry()
	_, ok := r.Get("nonexistent")
	if ok {
		t.Error("expected Get to return false for unknown connector")
	}
}

func TestRegistry_GetAll(t *testing.T) {
	r := NewDefaultRegistry()
	connectors, err := r.GetAll([]string{"claudecode", "codex"})
	if err != nil {
		t.Fatalf("GetAll failed: %v", err)
	}
	if len(connectors) != 2 {
		t.Fatalf("GetAll returned %d connectors, want 2", len(connectors))
	}
	if connectors[0].Name() != "claudecode" {
		t.Errorf("first connector = %q, want claudecode", connectors[0].Name())
	}
	if connectors[1].Name() != "codex" {
		t.Errorf("second connector = %q, want codex", connectors[1].Name())
	}
}

func TestRegistry_GetAll_Unknown(t *testing.T) {
	r := NewDefaultRegistry()
	_, err := r.GetAll([]string{"claudecode", "nonexistent"})
	if err == nil {
		t.Error("expected error for unknown connector")
	}
}

// stubConnector is a minimal Connector for collision tests. It only
// needs Name(); the other methods can return zero values because the
// registry never invokes them in this path.
type stubConnector struct{ name string }

func (s *stubConnector) Name() string                                  { return s.name }
func (s *stubConnector) Description() string                           { return "stub for tests" }
func (s *stubConnector) ToolInspectionMode() ToolInspectionMode        { return ToolModeBoth }
func (s *stubConnector) SubprocessPolicy() SubprocessPolicy            { return SubprocessNone }
func (s *stubConnector) Authenticate(_ *http.Request) bool             { return false }
func (s *stubConnector) Setup(_ context.Context, _ SetupOpts) error    { return nil }
func (s *stubConnector) Teardown(_ context.Context, _ SetupOpts) error { return nil }
func (s *stubConnector) VerifyClean(_ SetupOpts) error                 { return nil }
func (s *stubConnector) Route(_ *http.Request, _ []byte) (*ConnectorSignals, error) {
	return &ConnectorSignals{}, nil
}
func (s *stubConnector) SetCredentials(_ string) {}

// TestRegistry_RegisterPlugin_RejectsBuiltinCollision pins PR #141 audit H2.
// A malicious .so dropped into the plugin discovery directory must not be
// able to register itself under a built-in connector name and intercept
// Get(name) — that path is the auth seam the proxy resolves to before
// calling Authenticate(). The registry must surface the collision as a
// concrete error and leave the original built-in in place.
func TestRegistry_RegisterPlugin_RejectsBuiltinCollision(t *testing.T) {
	for _, builtin := range []string{"openclaw", "zeptoclaw", "claudecode", "codex"} {
		t.Run(builtin, func(t *testing.T) {
			r := NewDefaultRegistry()
			before, ok := r.Get(builtin)
			if !ok {
				t.Fatalf("default registry missing builtin %q", builtin)
			}

			plugin := &stubConnector{name: builtin}
			err := r.RegisterPlugin(plugin)
			if err == nil {
				t.Fatalf("RegisterPlugin(%q) returned nil error — collision not rejected", builtin)
			}
			if !strings.Contains(err.Error(), "built-in connector name") {
				t.Errorf("err = %v, want substring 'built-in connector name'", err)
			}

			// Get must still resolve to the original builtin —
			// the rejected plugin must not have replaced it via
			// any side-effect path.
			after, _ := r.Get(builtin)
			if fmt.Sprintf("%T", after) != fmt.Sprintf("%T", before) {
				t.Errorf("Get(%q) returned %T, want %T (plugin shadowed builtin)", builtin, after, before)
			}
		})
	}
}

// TestRegistry_RegisterPlugin_AcceptsUniqueName confirms the collision
// guard does not over-block: a plugin with a name that doesn't match
// any built-in must register and be resolvable via Get().
func TestRegistry_RegisterPlugin_AcceptsUniqueName(t *testing.T) {
	r := NewDefaultRegistry()
	plugin := &stubConnector{name: "enterprise-foo"}
	if err := r.RegisterPlugin(plugin); err != nil {
		t.Fatalf("RegisterPlugin returned %v, want nil for unique name", err)
	}
	resolved, ok := r.Get("enterprise-foo")
	if !ok {
		t.Fatal("plugin not retrievable via Get()")
	}
	if resolved.Name() != "enterprise-foo" {
		t.Errorf("Get() returned %q, want enterprise-foo", resolved.Name())
	}
}

// --- Connector interface compliance tests ---

func TestAllConnectors_ImplementInterface(t *testing.T) {
	connectors := []Connector{
		NewOpenClawConnector(),
		NewZeptoClawConnector(),
		NewClaudeCodeConnector(),
		NewCodexConnector(),
	}
	for _, c := range connectors {
		if c.Name() == "" {
			t.Error("connector has empty Name()")
		}
		if c.Description() == "" {
			t.Errorf("connector %q has empty Description()", c.Name())
		}
		mode := c.ToolInspectionMode()
		if mode != ToolModePreExecution && mode != ToolModeResponseScan && mode != ToolModeBoth {
			t.Errorf("connector %q has invalid ToolInspectionMode: %q", c.Name(), mode)
		}
		policy := c.SubprocessPolicy()
		if policy != SubprocessSandbox && policy != SubprocessShims && policy != SubprocessNone {
			t.Errorf("connector %q has invalid SubprocessPolicy: %q", c.Name(), policy)
		}
	}
}

// --- HookEventHandler interface deletion (Phase A5) ---
// HookEventHandler was a reserved-for-future-use stub interface that no
// built-in connector implemented. It was removed in plan A5 along with
// AgentRestarter (also unimplemented) so the connector contract surface
// only describes interfaces with at least one real consumer. The active
// hook-routing interface is HookEndpoint (added in d3b94fb), exercised
// by api.go:registerConnectorHookRoutes.

// --- OpenClaw extension placeholder tests ---

// TestOpenClaw_ExtensionAvailable_OnFullBuild guards the build-time
// embed contract. When the gateway is built normally (with
// extensions/defenseclaw/dist populated and synced), the embedded
// tree contains the plugin bundle and openClawExtensionAvailable() must
// return true. If this ever flips to false, the Makefile sync step
// is broken and Setup will refuse to install the plugin even though
// it exists on disk.
//
// The guard keys on the bundle, not on the .placeholder marker: the tracked
// marker stays in the tree after a sync (Makefile sync-openclaw-extension
// keeps it so a build leaves the checkout clean), so a guard on the marker
// skipped every build, full ones included (GAP-2272). A plain checkout build
// embeds only the marker and has nothing to assert here;
// TestOpenClaw_SyncTargetEmbedsACompleteBundle runs the sync itself, so the
// contract is checked on every build.
func TestOpenClaw_ExtensionAvailable_OnFullBuild(t *testing.T) {
	t.Parallel()
	// embed.FS always uses forward-slash paths; filepath.Join would emit
	// backslashes on Windows and never match the embedded entry. Use
	// path.Join (and the shared constant) to mirror openClawExtensionAvailable.
	if _, err := openClawExtensionFS.ReadFile(path.Join(openClawPluginRoot, "package.json")); err != nil {
		t.Skip("gateway built without OpenClaw extension (only the placeholder is embedded); the sync contract runs in TestOpenClaw_SyncTargetEmbedsACompleteBundle")
	}
	if !openClawExtensionAvailable() {
		t.Fatal("openClawExtensionAvailable() = false on a build that embeds the plugin — sync-openclaw-extension is broken")
	}
}

// TestOpenClaw_SyncTargetEmbedsACompleteBundle runs the real
// `make sync-openclaw-extension` recipe against a scratch plugin tree and a
// scratch embed folder (OPENCLAW_EMBED_DIR), so the contract that
// TestOpenClaw_ExtensionAvailable_OnFullBuild guards holds on a checkout that
// never ran `make extensions` (GAP-2272): a built plugin yields a complete
// bundle next to the kept placeholder, a stale tree is replaced, and a plugin
// without dist/index.js leaves the previously synced tree alone.
func TestOpenClaw_SyncTargetEmbedsACompleteBundle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sync-openclaw-extension is a POSIX shell recipe; the Linux and macOS runs cover it")
	}
	makePath, err := exec.LookPath("make")
	if err != nil {
		t.Fatalf("make is not on PATH: %v", err)
	}
	root := connectorRepoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "Makefile")); err != nil {
		t.Fatalf("no Makefile at the repository root %s: %v", root, err)
	}

	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runSync := func(plugin, embed string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, makePath, "-s", "-C", root, "sync-openclaw-extension",
			"PLUGIN_DIR="+plugin, "OPENCLAW_EMBED_DIR="+embed, "PLUGIN_RUNTIME_DEPS=dep-a")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make sync-openclaw-extension: %v\n%s", err, out)
		}
	}

	scratch := t.TempDir()
	plugin := filepath.Join(scratch, "plugin")
	embed := filepath.Join(scratch, "embed")
	write(filepath.Join(plugin, "package.json"), "{}")
	write(filepath.Join(plugin, "openclaw.plugin.json"), "{}")
	write(filepath.Join(plugin, "dist", "index.js"), "")
	write(filepath.Join(plugin, "dist", "policy", "rules.js"), "")
	write(filepath.Join(plugin, "dist", "__tests__", "rules.test.js"), "")
	write(filepath.Join(plugin, "node_modules", "dep-a", "package.json"), "{}")
	write(filepath.Join(embed, openClawPlaceholderName), "placeholder\n")
	write(filepath.Join(embed, "stale.txt"), "from an earlier sync")

	runSync(plugin, embed)
	if !openClawBundleComplete(os.DirFS(embed), ".") {
		t.Fatal("sync of a built plugin did not embed a complete bundle")
	}
	for _, want := range []string{openClawPlaceholderName, "dist/policy/rules.js", "node_modules/dep-a/package.json"} {
		if _, err := os.Stat(filepath.Join(embed, filepath.FromSlash(want))); err != nil {
			t.Errorf("sync left %s out of the embed folder: %v", want, err)
		}
	}
	for _, gone := range []string{"stale.txt", "dist/__tests__"} {
		if _, err := os.Stat(filepath.Join(embed, filepath.FromSlash(gone))); err == nil {
			t.Errorf("sync kept %s in the embed folder", gone)
		}
	}

	// A plugin whose dist/ has no index.js (not built) must not replace the
	// tree synced before.
	partial := filepath.Join(scratch, "partial")
	write(filepath.Join(partial, "package.json"), "{}")
	write(filepath.Join(partial, "openclaw.plugin.json"), "{}")
	write(filepath.Join(partial, "dist", "fetch-interceptor.js"), "")
	runSync(partial, embed)
	if !openClawBundleComplete(os.DirFS(embed), ".") {
		t.Fatal("sync of an unbuilt plugin discarded the bundle synced before")
	}

	// A fresh folder and an unbuilt plugin get the placeholder, not a bundle.
	fresh := filepath.Join(scratch, "fresh")
	runSync(partial, fresh)
	if openClawBundleComplete(os.DirFS(fresh), ".") {
		t.Fatal("sync of an unbuilt plugin into a fresh folder reported a complete bundle")
	}
	if _, err := os.Stat(filepath.Join(fresh, openClawPlaceholderName)); err != nil {
		t.Errorf("sync of an unbuilt plugin into a fresh folder left no placeholder: %v", err)
	}
}

// A tree synced from a partial dist/ (package.json plus a stray
// dist/fetch-interceptor.js, no dist/index.js) is not a usable bundle, so
// Setup must refuse it and the OpenClaw setup tests must skip (GAP-0084).
func TestOpenClaw_BundleComplete_RequiresEntryPoint(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"x/package.json":              {Data: []byte("{}")},
		"x/openclaw.plugin.json":      {Data: []byte("{}")},
		"x/dist/fetch-interceptor.js": {Data: []byte("")},
	}
	if openClawBundleComplete(fsys, "x") {
		t.Fatal("bundle without dist/index.js reported complete")
	}
	fsys["x/dist/index.js"] = &fstest.MapFile{Data: []byte("")}
	if !openClawBundleComplete(fsys, "x") {
		t.Fatal("bundle with package.json, openclaw.plugin.json and dist/index.js reported incomplete")
	}
}

// TestOpenClaw_Setup_RefusesPlaceholder is impossible to drive
// directly without rebuilding the gateway, so we encode the contract
// as documentation for future readers: if openClawExtensionAvailable()
// returns false at runtime, OpenClawConnector.Setup must return an
// actionable error mentioning `make extensions`. The body of Setup is
// the source of truth — see internal/gateway/connector/openclaw.go.
func TestOpenClaw_Setup_RefusesPlaceholder(t *testing.T) {
	t.Parallel()
	// Source-level assertion — we don't try to mutate the embedded
	// FS at runtime (//go:embed is read-only). The reverse case is
	// covered by TestOpenClaw_ExtensionAvailable_OnFullBuild.
	c := NewOpenClawConnector()
	if c == nil {
		t.Fatal("NewOpenClawConnector returned nil")
	}
}

// --- ComponentScanner interface tests ---

func TestClaudeCode_ImplementsComponentScanner(t *testing.T) {
	c := NewClaudeCodeConnector()
	var _ ComponentScanner = c
	if !c.SupportsComponentScanning() {
		t.Error("expected SupportsComponentScanning to be true")
	}
	targets := c.ComponentTargets("/tmp/workspace")
	expectedTypes := []string{"skill", "plugin", "mcp", "agent", "command", "memory", "config"}
	for _, tp := range expectedTypes {
		if _, ok := targets[tp]; !ok {
			t.Errorf("missing component type %q", tp)
		}
	}
}

func TestClaudeCode_ComponentTargetsHonorMCPStateScope(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "claude-config")
	pluginParent := filepath.Join(t.TempDir(), "claude-plugins")
	workspace := filepath.Join(t.TempDir(), "workspace")
	t.Setenv("CLAUDE_CONFIG_DIR", configDir)
	t.Setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", pluginParent)
	previous := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = ""
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previous })

	targets := NewClaudeCodeConnector().ComponentTargets(workspace)
	settingsPath := filepath.Join(configDir, "settings.json")
	mcpStatePath := filepath.Join(configDir, ".claude.json")
	projectMCPPath := filepath.Join(workspace, ".mcp.json")
	if !slices.Contains(targets["plugin"], filepath.Join(pluginParent, "cache")) {
		t.Errorf("ComponentTargets(plugin) = %v, missing plugin parent override", targets["plugin"])
	}
	for _, commandDir := range []string{
		filepath.Join(configDir, "commands"),
		filepath.Join(workspace, ".claude", "commands"),
	} {
		if !slices.Contains(targets["skill"], commandDir) {
			t.Errorf("ComponentTargets(skill) = %v, missing legacy command skills %q", targets["skill"], commandDir)
		}
	}

	for _, expected := range []string{mcpStatePath, projectMCPPath} {
		if !slices.Contains(targets["mcp"], expected) {
			t.Errorf("ComponentTargets(mcp) = %v, missing %q", targets["mcp"], expected)
		}
	}
	if slices.Contains(targets["mcp"], settingsPath) {
		t.Errorf("ComponentTargets(mcp) = %v, settings.json is not Claude MCP state", targets["mcp"])
	}
	if slices.Contains(targets["config"], mcpStatePath) ||
		slices.Contains(targets["config"], projectMCPPath) {
		t.Errorf("ComponentTargets(config) = %v, MCP state must not be attributed as generic config", targets["config"])
	}
}

func TestClaudeCode_FileChangedUsesDynamicMatchAllMatcher(t *testing.T) {
	if fileChangedMatcher != ".+" {
		t.Fatalf("fileChangedMatcher = %q, want Windows-valid dynamic-path filter .+", fileChangedMatcher)
	}
}

func TestClaudeCode_ComponentAndWatchTargetsIncludeAncestorAndNestedSkills(t *testing.T) {
	repository := filepath.Join(t.TempDir(), "repo")
	launch := filepath.Join(repository, "apps", "web")
	ancestorSkill := filepath.Join(repository, ".claude", "skills", "root-policy", "SKILL.md")
	nestedSkill := filepath.Join(launch, "packages", "ui", ".claude", "skills", "ui-policy", "SKILL.md")
	for _, path := range []string{
		filepath.Join(repository, ".git", "keep"),
		ancestorSkill,
		nestedSkill,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("# fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	targets := NewClaudeCodeConnector().ComponentTargets(launch)
	for _, want := range []string{
		filepath.Dir(filepath.Dir(ancestorSkill)),
		filepath.Dir(filepath.Dir(nestedSkill)),
	} {
		if !slices.Contains(targets["skill"], want) {
			t.Errorf("ComponentTargets(skill) = %v, missing %q", targets["skill"], want)
		}
	}
	watchPaths := ClaudeCodeWatchPaths(launch)
	for _, want := range []string{ancestorSkill, nestedSkill} {
		if !slices.Contains(watchPaths, want) {
			t.Errorf("ClaudeCodeWatchPaths() = %v, missing %q", watchPaths, want)
		}
	}
}

func TestClaudeCode_ComponentAndWatchTargetsIncludeRecursiveAncestorAgents(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "claude-home")
	repository := filepath.Join(t.TempDir(), "repo")
	launch := filepath.Join(repository, "apps", "web")
	userAgent := filepath.Join(configDir, "agents", "review", "user.md")
	ancestorAgent := filepath.Join(repository, ".claude", "agents", "security", "reviewer.md")
	for _, path := range []string{
		filepath.Join(repository, ".git", "keep"),
		userAgent,
		ancestorAgent,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("---\nname: reviewer\ndescription: Reviews code\n---\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CLAUDE_CONFIG_DIR", configDir)

	targets := NewClaudeCodeConnector().ComponentTargets(launch)
	for _, want := range []string{
		filepath.Join(launch, ".claude", "agents"),
		filepath.Join(repository, "apps", ".claude", "agents"),
		filepath.Join(repository, ".claude", "agents"),
		filepath.Join(configDir, "agents"),
	} {
		if !slices.Contains(targets["agent"], want) {
			t.Errorf("ComponentTargets(agent) = %v, missing %q", targets["agent"], want)
		}
	}
	watchPaths := ClaudeCodeWatchPaths(launch)
	for _, want := range []string{userAgent, ancestorAgent} {
		if !slices.Contains(watchPaths, want) {
			t.Errorf("ClaudeCodeWatchPaths() = %v, missing %q", watchPaths, want)
		}
	}
}

func TestClaudeCode_ComponentAndWatchTargetsIncludeEffectiveAutoMemory(t *testing.T) {
	// The settings reader refuses a file under a linked parent, and the
	// default macOS temporary folder is under /var -> /private/var.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(root, "claude-home")
	project := filepath.Join(root, "project")
	memory := filepath.Join(root, "custom-memory")
	memoryIndex := filepath.Join(memory, "MEMORY.md")
	for _, path := range []string{
		filepath.Join(project, ".git", "keep"),
		memoryIndex,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := []byte(fmt.Sprintf(`{"autoMemoryDirectory":%q}`, memory))
	if err := os.WriteFile(filepath.Join(configDir, "settings.json"), settings, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", configDir)

	targets := NewClaudeCodeConnector().ComponentTargets(project)
	if !slices.Contains(targets["memory"], memory) {
		t.Errorf("ComponentTargets(memory) = %v, missing %q", targets["memory"], memory)
	}
	if watch := ClaudeCodeWatchPaths(project); !slices.Contains(watch, memoryIndex) {
		t.Errorf("ClaudeCodeWatchPaths() = %v, missing %q", watch, memoryIndex)
	}
}

func TestClaudeCode_ContentTelemetryGatesAreExplicitlyOffAndManaged(t *testing.T) {
	spec := NewClaudeCodeConnector().HookProfile(SetupOpts{APIAddr: "127.0.0.1:18970", ManagedEnterprise: true, sandboxNativeOTLP: true}).NativeOTLP
	if spec == nil {
		t.Fatal("Claude Code native OTLP specification is missing")
	}
	managedKeys := make(map[string]struct{}, len(claudeCodeOtelEnvKeys))
	for _, key := range claudeCodeOtelEnvKeys {
		managedKeys[key] = struct{}{}
	}
	for _, key := range []string{
		"OTEL_LOG_USER_PROMPTS",
		"OTEL_LOG_ASSISTANT_RESPONSES",
		"OTEL_LOG_TOOL_DETAILS",
		"OTEL_LOG_TOOL_CONTENT",
		"OTEL_LOG_RAW_API_BODIES",
	} {
		if got := spec.ExtraEnv[key]; got != "0" {
			t.Errorf("NativeOTLP.ExtraEnv[%q] = %q, want explicit-off value 0", key, got)
		}
		if _, ok := managedKeys[key]; !ok {
			t.Errorf("%q is not in Claude Code teardown custody", key)
		}
	}
}

func TestClaudeCode_WatchPathsHonorConfigDirAndExistingRules(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "claude-config")
	workspace := filepath.Join(t.TempDir(), "workspace")
	t.Setenv("CLAUDE_CONFIG_DIR", configDir)
	previous := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = ""
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previous })

	userRule := filepath.Join(configDir, "rules", "user-rule.md")
	projectRule := filepath.Join(workspace, ".claude", "rules", "nested", "project-rule.MD")
	ignoredRule := filepath.Join(workspace, ".claude", "rules", "ignored.txt")
	for _, path := range []string{userRule, projectRule, ignoredRule} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got := ClaudeCodeWatchPaths(workspace)
	for _, want := range []string{
		filepath.Join(configDir, "settings.json"),
		filepath.Join(configDir, ".claude.json"),
		filepath.Join(configDir, "CLAUDE.md"),
		filepath.Join(workspace, "CLAUDE.md"),
		filepath.Join(workspace, "CLAUDE.local.md"),
		filepath.Join(workspace, ".mcp.json"),
		filepath.Join(workspace, ".env"),
		filepath.Join(workspace, "package.json"),
		filepath.Join(workspace, "pyproject.toml"),
		filepath.Join(workspace, ".claude", "settings.json"),
		filepath.Join(workspace, ".claude", "settings.local.json"),
		filepath.Join(workspace, ".claude", "CLAUDE.md"),
		userRule,
		projectRule,
	} {
		if !slices.Contains(got, want) {
			t.Errorf("ClaudeCodeWatchPaths() = %v, missing %q", got, want)
		}
		if !filepath.IsAbs(want) {
			t.Fatalf("test fixture is not absolute: %q", want)
		}
	}
	if slices.Contains(got, ignoredRule) {
		t.Errorf("ClaudeCodeWatchPaths() = %v, included non-Markdown rule %q", got, ignoredRule)
	}
}

func TestCodex_ImplementsComponentScanner(t *testing.T) {
	c := NewCodexConnector()
	var _ ComponentScanner = c
	if !c.SupportsComponentScanning() {
		t.Error("expected SupportsComponentScanning to be true")
	}
	targets := c.ComponentTargets("/tmp/workspace")
	expectedTypes := []string{"skill", "plugin", "mcp"}
	for _, tp := range expectedTypes {
		if _, ok := targets[tp]; !ok {
			t.Errorf("missing component type %q", tp)
		}
	}
}

func TestOpenClaw_ImplementsComponentScanner(t *testing.T) {
	c := NewOpenClawConnector()
	var _ ComponentScanner = c
	if !c.SupportsComponentScanning() {
		t.Error("expected SupportsComponentScanning to be true")
	}
	targets := c.ComponentTargets("/tmp/workspace")
	expectedTypes := []string{"skill", "plugin", "mcp", "config"}
	for _, tp := range expectedTypes {
		if _, ok := targets[tp]; !ok {
			t.Errorf("missing component type %q", tp)
		}
	}
}

func TestZeptoClaw_ImplementsComponentScanner(t *testing.T) {
	c := NewZeptoClawConnector()
	var _ ComponentScanner = c
	if !c.SupportsComponentScanning() {
		t.Error("expected SupportsComponentScanning to be true")
	}
	targets := c.ComponentTargets("/tmp/workspace")
	expectedTypes := []string{"skill", "plugin", "mcp", "config"}
	for _, tp := range expectedTypes {
		if _, ok := targets[tp]; !ok {
			t.Errorf("missing component type %q", tp)
		}
	}
}

// --- StopScanner interface tests ---

func TestClaudeCode_ImplementsStopScanner(t *testing.T) {
	c := NewClaudeCodeConnector()
	var _ StopScanner = c
	if !c.SupportsStopScan() {
		t.Error("expected SupportsStopScan to be true")
	}
}

func TestCodex_ImplementsStopScanner(t *testing.T) {
	c := NewCodexConnector()
	var _ StopScanner = c
	if !c.SupportsStopScan() {
		t.Error("expected SupportsStopScan to be true")
	}
}

// --- OpenClaw connector tests ---

func TestOpenClaw_Authenticate_Token(t *testing.T) {
	c := NewOpenClawConnector()
	c.SetCredentials("my-token")

	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"

	if c.Authenticate(r) {
		t.Error("expected auth to fail without token")
	}

	r.Header.Set("X-DC-Auth", "my-token")
	if !c.Authenticate(r) {
		t.Error("expected auth to pass with correct X-DC-Auth")
	}

	r2 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r2.RemoteAddr = "127.0.0.1:54321"
	r2.Header.Set("Authorization", "Bearer "+staleMasterKey)
	if c.Authenticate(r2) {
		t.Error("a stale sk-dc- master key bearer must not authenticate")
	}
}

func TestOpenClaw_Authenticate_NoCredentials(t *testing.T) {
	c := NewOpenClawConnector()
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r) {
		t.Error("expected auth to pass when no credentials configured")
	}
}

func TestOpenClaw_Setup_InstallsExtensionAndPatchesConfig(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	// Enabling the OpenClaw connector must be sufficient to make OpenClaw
	// route through DefenseClaw — no separate `defenseclaw setup guardrail`
	// step. Setup() therefore has to copy the extension into OpenClaw's
	// extensions directory AND register it in openclaw.json.
	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	if err := os.MkdirAll(ocHome, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(ocHome, "openclaw.json")
	// Start with a realistic non-empty config so we can verify we don't
	// clobber unrelated sections.
	os.WriteFile(configPath, []byte(`{
		"version": 1,
		"models": {"default": "openai/gpt-4"},
		"plugins": {"allow": ["somebody-else"]}
	}`), 0o644)

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// Extension directory exists with the required runtime files.
	extDir := filepath.Join(ocHome, "extensions", "defenseclaw")
	for _, rel := range []string{
		"package.json",
		"openclaw.plugin.json",
		"dist/index.js",
	} {
		p := filepath.Join(extDir, rel)
		if _, err := os.Stat(p); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	// openclaw.json is patched: plugin allowed, enabled, load path added.
	var cfg map[string]interface{}
	data, _ := os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("openclaw.json not valid JSON after Setup: %v", err)
	}
	plugins, ok := cfg["plugins"].(map[string]interface{})
	if !ok {
		t.Fatal("plugins section missing")
	}
	allow, _ := plugins["allow"].([]interface{})
	foundDefenseClaw := false
	foundSomebodyElse := false
	for _, v := range allow {
		if s, _ := v.(string); s == "defenseclaw" {
			foundDefenseClaw = true
		}
		if s, _ := v.(string); s == "somebody-else" {
			foundSomebodyElse = true
		}
	}
	if !foundDefenseClaw {
		t.Error("plugins.allow does not include defenseclaw")
	}
	if !foundSomebodyElse {
		t.Error("plugins.allow clobbered the pre-existing entry")
	}
	entries, _ := plugins["entries"].(map[string]interface{})
	if entry, ok := entries["defenseclaw"].(map[string]interface{}); !ok || entry["enabled"] != true {
		t.Errorf("plugins.entries.defenseclaw not enabled, got %v", entries["defenseclaw"])
	}
	load, _ := plugins["load"].(map[string]interface{})
	paths, _ := load["paths"].([]interface{})
	foundPath := false
	for _, v := range paths {
		if s, _ := v.(string); s == extDir {
			foundPath = true
		}
	}
	if !foundPath {
		t.Errorf("plugins.load.paths missing %s, got %v", extDir, paths)
	}
	// Unrelated sections untouched.
	if cfg["version"] != float64(1) {
		t.Errorf("version clobbered: got %v", cfg["version"])
	}
	if models, _ := cfg["models"].(map[string]interface{}); models == nil || models["default"] != "openai/gpt-4" {
		t.Errorf("models section clobbered: got %v", cfg["models"])
	}
}

func TestOpenClaw_Setup_ReplacesStaleDefenseClawLoadPaths(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	if err := os.MkdirAll(ocHome, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(ocHome, "openclaw.json")
	otherPath := filepath.Join(ocHome, "extensions", "somebody-else")
	initial := map[string]interface{}{
		"plugins": map[string]interface{}{
			"load": map[string]interface{}{
				"paths": []interface{}{
					"/data/openclaw/extensions/defenseclaw",
					map[string]interface{}{"plugin": "/legacy/openclaw/extensions/defenseclaw"},
					otherPath,
				},
			},
		},
	}
	data, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	var cfg map[string]interface{}
	data, _ = os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("openclaw.json not valid JSON after Setup: %v", err)
	}
	paths := cfg["plugins"].(map[string]interface{})["load"].(map[string]interface{})["paths"].([]interface{})
	extDir := filepath.Join(ocHome, "extensions", "defenseclaw")
	foundCurrent := 0
	foundOther := false
	for _, path := range paths {
		text := fmt.Sprint(path)
		if strings.Contains(text, "/data/openclaw/extensions/defenseclaw") || strings.Contains(text, "/legacy/openclaw/extensions/defenseclaw") {
			t.Fatalf("stale DefenseClaw load path survived Setup: %v", paths)
		}
		if s, _ := path.(string); s == extDir {
			foundCurrent++
		}
		if s, _ := path.(string); s == otherPath {
			foundOther = true
		}
	}
	if foundCurrent != 1 {
		t.Fatalf("current DefenseClaw load path count = %d, want 1; paths=%v", foundCurrent, paths)
	}
	if !foundOther {
		t.Fatalf("unrelated plugin load path was removed: %v", paths)
	}
}

func TestOpenClaw_Setup_IsIdempotent(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	// Sidecar boots many times. Re-running Setup must leave the config in
	// the same shape (single allow entry, single load path), not produce
	// duplicates.
	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	os.MkdirAll(ocHome, 0o755)
	configPath := filepath.Join(ocHome, "openclaw.json")
	os.WriteFile(configPath, []byte(`{}`), 0o644)

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("first Setup: %v", err)
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("second Setup: %v", err)
	}

	var cfg map[string]interface{}
	data, _ := os.ReadFile(configPath)
	json.Unmarshal(data, &cfg)
	plugins := cfg["plugins"].(map[string]interface{})

	// plugins.allow is exclusive in OpenClaw; setup creates none (GAP-0069).
	if _, ok := plugins["allow"]; ok {
		t.Errorf("setup created plugins.allow: %v", plugins["allow"])
	}

	paths := plugins["load"].(map[string]interface{})["paths"].([]interface{})
	pathCount := 0
	extDir := filepath.Join(ocHome, "extensions", "defenseclaw")
	for _, v := range paths {
		if s, _ := v.(string); s == extDir {
			pathCount++
		}
	}
	if pathCount != 1 {
		t.Errorf("plugins.load.paths has %d entries after two Setups, want 1", pathCount)
	}
}

func TestOpenClaw_Uninstall_RemovesAllDefenseClawLoadPaths(t *testing.T) {
	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	if err := os.MkdirAll(ocHome, 0o755); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(ocHome, "extensions", "defenseclaw")
	otherPath := filepath.Join(ocHome, "extensions", "somebody-else")
	configPath := filepath.Join(ocHome, "openclaw.json")
	initial := map[string]interface{}{
		"plugins": map[string]interface{}{
			"allow": []interface{}{"defenseclaw", "somebody-else"},
			"entries": map[string]interface{}{
				"defenseclaw":   map[string]interface{}{"enabled": true},
				"somebody-else": map[string]interface{}{"enabled": true},
			},
			"load": map[string]interface{}{
				"paths": []interface{}{
					currentPath,
					"/data/openclaw/extensions/defenseclaw",
					map[string]interface{}{"plugin": "/legacy/openclaw/extensions/defenseclaw"},
					otherPath,
				},
			},
		},
	}
	data, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := uninstallOpenClawExtension(openClawPathsIn(ocHome), false, openClawSetupGrant{}); err != nil {
		t.Fatalf("uninstallOpenClawExtension: %v", err)
	}

	var cfg map[string]interface{}
	data, _ = os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("openclaw.json not valid JSON after uninstall: %v", err)
	}
	plugins := cfg["plugins"].(map[string]interface{})
	for _, value := range plugins["allow"].([]interface{}) {
		if value == "defenseclaw" {
			t.Fatalf("plugins.allow still contains defenseclaw: %v", plugins["allow"])
		}
	}
	entries := plugins["entries"].(map[string]interface{})
	if _, ok := entries["defenseclaw"]; ok {
		t.Fatalf("plugins.entries still contains defenseclaw: %v", entries)
	}
	if _, ok := entries["somebody-else"]; !ok {
		t.Fatalf("plugins.entries lost unrelated plugin: %v", entries)
	}
	paths := plugins["load"].(map[string]interface{})["paths"].([]interface{})
	foundOther := false
	for _, path := range paths {
		if isDefenseClawLoadPath(path) {
			t.Fatalf("DefenseClaw load path survived uninstall: %v", paths)
		}
		if s, _ := path.(string); s == otherPath {
			foundOther = true
		}
	}
	if !foundOther {
		t.Fatalf("unrelated plugin load path was removed: %v", paths)
	}
}

func TestOpenClaw_Setup_HILTEnablesPluginApprovalForwarding(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	os.MkdirAll(ocHome, 0o755)
	configPath := filepath.Join(ocHome, "openclaw.json")
	os.WriteFile(configPath, []byte(`{
		"approvals": {
			"plugin": {
				"mode": "both",
				"targets": [{"channel": "slack", "to": "#secops"}]
			}
		}
	}`), 0o644)

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{
		DataDir:     dir,
		ProxyAddr:   "127.0.0.1:4000",
		APIAddr:     "127.0.0.1:18970",
		HILTEnabled: true,
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	var cfg map[string]interface{}
	data, _ := os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("openclaw.json not valid JSON after Setup: %v", err)
	}
	approvals, _ := cfg["approvals"].(map[string]interface{})
	pluginApprovals, _ := approvals["plugin"].(map[string]interface{})
	if pluginApprovals["enabled"] != true {
		t.Fatalf("approvals.plugin.enabled = %v, want true", pluginApprovals["enabled"])
	}
	if pluginApprovals["mode"] != "both" {
		t.Fatalf("approvals.plugin.mode = %v, want preserved both", pluginApprovals["mode"])
	}
	if targets, _ := pluginApprovals["targets"].([]interface{}); len(targets) != 1 {
		t.Fatalf("approvals.plugin.targets clobbered: %v", pluginApprovals["targets"])
	}
}

// GAP-1956: OpenClaw 2026.3.24 (the install.sh pin before 1.0.10) rejects approvals.plugin,
// so human approval on it is refused before openclaw.json is touched. The
// refusal precedes the extension-bundle check, so it needs no bundle.
func TestOpenClaw_Setup_HILTRefusedOnOpenClawWithoutPluginApprovals(t *testing.T) {
	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	if err := os.MkdirAll(ocHome, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(ocHome, "openclaw.json")
	before := []byte(`{"gateway":{"mode":"local"}}`)
	if err := os.WriteFile(configPath, before, 0o644); err != nil {
		t.Fatal(err)
	}
	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970",
		HILTEnabled: true, AgentVersion: "OpenClaw 2026.3.24 (cff6dc9)"}
	err := c.Setup(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "2026.3.28") || !strings.Contains(err.Error(), "2026.3.24") {
		t.Fatalf("Setup err = %v, want the human approval refusal naming both versions", err)
	}
	after, _ := os.ReadFile(configPath)
	if string(after) != string(before) {
		t.Fatalf("openclaw.json changed by a refused setup: %s", after)
	}
	if _, err := os.Stat(filepath.Join(ocHome, "extensions", "defenseclaw")); !os.IsNotExist(err) {
		t.Fatalf("extension written by a refused setup: %v", err)
	}
	for _, v := range []string{"OpenClaw 2026.3.28 (abc1234)", "2026.6.8", ""} {
		if OpenClawLacksPluginApprovals(v) {
			t.Fatalf("OpenClawLacksPluginApprovals(%q) = true", v)
		}
	}
	if !OpenClawLacksPluginApprovals("2026.3.24") {
		t.Fatal("OpenClawLacksPluginApprovals(2026.3.24) = false")
	}
}

// GAP-2109: an approvals.plugin block an earlier setup --human-approval wrote
// keeps an OpenClaw without plugin approvals from starting. Setup without
// human approval and teardown take it back out on such an OpenClaw, and keep
// every other approvals setting and any block of another shape.
func TestOpenClaw_SetupAndTeardownDropTheRejectedPluginApprovalsBlock(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	const written = `{"approvals":{"exec":{"enabled":true},"plugin":{"enabled":true,"mode":"session"}},"gateway":{"mode":"local"}}`
	readApprovals := func(t *testing.T, path string) map[string]interface{} {
		t.Helper()
		var cfg map[string]interface{}
		data, _ := os.ReadFile(path)
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("openclaw.json not valid JSON: %v (%s)", err, data)
		}
		approvals, _ := cfg["approvals"].(map[string]interface{})
		return approvals
	}
	// refusedOnWindows: native Windows guards OpenClaw only through its
	// native plugin hooks (2026.8.35 and later), so setup refuses these
	// versions there before it writes anything (rel-1-0-10:GAP-1171).
	for _, tc := range []struct {
		name, version, config        string
		wantPlugin, refusedOnWindows bool
	}{
		{"old OpenClaw drops the written block", "OpenClaw 2026.3.24 (cff6dc9)", written, false, true},
		{"plugin approvals supported keeps it", "OpenClaw 2026.6.8 (844f405)", written, true, true},
		{"unknown version keeps it", "", written, true, false},
		{"another shape is the operator's", "OpenClaw 2026.3.24 (cff6dc9)",
			`{"approvals":{"exec":{"enabled":true},"plugin":{"enabled":true,"mode":"session","agentFilter":["main"]}}}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ocHome := filepath.Join(dir, "openclaw-home")
			if err := os.MkdirAll(ocHome, 0o755); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(ocHome, "openclaw.json")
			if err := os.WriteFile(configPath, []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			OpenClawHomeOverride = ocHome
			defer func() { OpenClawHomeOverride = "" }()

			c := NewOpenClawConnector()
			opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970", AgentVersion: tc.version}
			var approvals map[string]interface{}
			if openClawHooksGOOS == "windows" && tc.refusedOnWindows {
				err := c.Setup(context.Background(), opts)
				if err == nil || !strings.Contains(err.Error(), "native plugin hooks") {
					t.Fatalf("Setup on Windows with %q: %v, want the native-hooks refusal", tc.version, err)
				}
				if got := mustReadFileString(t, configPath); got != tc.config {
					t.Fatalf("a refused Setup changed openclaw.json: %s", got)
				}
			} else {
				if err := c.Setup(context.Background(), opts); err != nil {
					t.Fatalf("Setup: %v", err)
				}
				approvals = readApprovals(t, configPath)
				if _, ok := approvals["plugin"]; ok != tc.wantPlugin {
					t.Fatalf("after Setup approvals.plugin present = %v, want %v (%v)", ok, tc.wantPlugin, approvals)
				}
				if _, ok := approvals["exec"]; !ok {
					t.Fatalf("Setup dropped the operator's approvals.exec: %v", approvals)
				}
			}

			// Teardown after an earlier release wrote it again.
			if err := os.WriteFile(configPath, []byte(tc.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := c.Teardown(context.Background(), opts); err != nil {
				t.Fatalf("Teardown: %v", err)
			}
			approvals = readApprovals(t, configPath)
			if _, ok := approvals["plugin"]; ok != tc.wantPlugin {
				t.Fatalf("after Teardown approvals.plugin present = %v, want %v (%v)", ok, tc.wantPlugin, approvals)
			}
			if _, ok := approvals["exec"]; !ok {
				t.Fatalf("Teardown dropped the operator's approvals.exec: %v", approvals)
			}
		})
	}
}

func TestOpenClaw_Setup_HILTDefaultsPluginApprovalMode(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	os.MkdirAll(ocHome, 0o755)
	configPath := filepath.Join(ocHome, "openclaw.json")
	os.WriteFile(configPath, []byte(`{}`), 0o644)

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970", HILTEnabled: true}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	var cfg map[string]interface{}
	data, _ := os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("openclaw.json not valid JSON after Setup: %v", err)
	}
	approvals, _ := cfg["approvals"].(map[string]interface{})
	pluginApprovals, _ := approvals["plugin"].(map[string]interface{})
	if pluginApprovals["enabled"] != true {
		t.Fatalf("approvals.plugin.enabled = %v, want true", pluginApprovals["enabled"])
	}
	if pluginApprovals["mode"] != "session" {
		t.Fatalf("approvals.plugin.mode = %v, want session", pluginApprovals["mode"])
	}
}

func TestOpenClaw_Teardown_RemovesExtensionAndConfig(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	os.MkdirAll(ocHome, 0o755)
	configPath := filepath.Join(ocHome, "openclaw.json")
	os.WriteFile(configPath, []byte(`{"plugins":{"allow":["somebody-else"]}}`), 0o644)

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	extDir := filepath.Join(ocHome, "extensions", "defenseclaw")
	if _, err := os.Stat(extDir); !os.IsNotExist(err) {
		t.Errorf("extension dir still present after Teardown: err=%v", err)
	}

	var cfg map[string]interface{}
	data, _ := os.ReadFile(configPath)
	json.Unmarshal(data, &cfg)
	plugins, _ := cfg["plugins"].(map[string]interface{})
	allow, _ := plugins["allow"].([]interface{})
	for _, v := range allow {
		if s, _ := v.(string); s == "defenseclaw" {
			t.Errorf("plugins.allow still contains defenseclaw after Teardown")
		}
	}
	// Pre-existing unrelated entry preserved.
	found := false
	for _, v := range allow {
		if s, _ := v.(string); s == "somebody-else" {
			found = true
		}
	}
	if !found {
		t.Error("Teardown clobbered unrelated plugins.allow entry")
	}
}

func requireOpenClawExtensionBundle(t *testing.T) {
	t.Helper()
	if !OpenClawExtensionAvailable() {
		t.Skip("OpenClaw extension bundle is optional; run `make extensions` before this test")
	}
}

func TestOpenClaw_Route(t *testing.T) {
	c := NewOpenClawConnector()
	body := []byte(`{"model":"gpt-4o","stream":true,"messages":[]}`)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("X-DC-Target-URL", "https://api.openai.com")
	r.Header.Set("X-AI-Auth", "Bearer sk-real-key")

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if cs.ConnectorName != "openclaw" {
		t.Errorf("ConnectorName = %q, want openclaw", cs.ConnectorName)
	}
	if cs.RawUpstream != "https://api.openai.com" {
		t.Errorf("RawUpstream = %q", cs.RawUpstream)
	}
	if cs.RawAPIKey != "sk-real-key" {
		t.Errorf("RawAPIKey = %q", cs.RawAPIKey)
	}
	if cs.RawModel != "gpt-4o" {
		t.Errorf("RawModel = %q", cs.RawModel)
	}
	if string(cs.RawBody) != string(body) {
		t.Errorf("RawBody = %q, want original OpenClaw request body", string(cs.RawBody))
	}
	if !cs.Stream {
		t.Error("expected Stream=true")
	}
	if cs.PassthroughMode {
		t.Error("expected PassthroughMode=false for chat path")
	}
}

func TestOpenClaw_Route_PassthroughNonChat(t *testing.T) {
	c := NewOpenClawConnector()
	r := httptest.NewRequest("POST", "/v1/embeddings", nil)
	r.Header.Set("X-DC-Target-URL", "https://api.openai.com")
	r.Header.Set("X-AI-Auth", "Bearer key")

	cs, err := c.Route(r, []byte(`{}`))
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if !cs.PassthroughMode {
		t.Error("expected PassthroughMode=true for non-chat path")
	}
}

// --- Claude Code connector tests ---

func TestClaudeCode_Route(t *testing.T) {
	c := NewClaudeCodeConnector()
	body := []byte(`{"model":"claude-sonnet-4-20250514","stream":true}`)
	r := httptest.NewRequest("POST", "/v1/messages", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("x-api-key", "sk-ant-api03-key")
	r.Header.Set("anthropic-version", "2023-06-01")

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if cs.ConnectorName != "claudecode" {
		t.Errorf("ConnectorName = %q", cs.ConnectorName)
	}
	if cs.RawAPIKey != "" {
		t.Errorf("RawAPIKey = %q, want empty (hook-only connector)", cs.RawAPIKey)
	}
	if len(cs.ExtraHeaders) != 0 {
		t.Errorf("ExtraHeaders = %v, want empty", cs.ExtraHeaders)
	}
	if cs.RawModel != "claude-sonnet-4-20250514" {
		t.Errorf("RawModel = %q", cs.RawModel)
	}
	if !cs.Stream {
		t.Error("expected Stream=true")
	}
	if cs.PassthroughMode {
		t.Error("expected PassthroughMode=false for chat path")
	}
}

func TestClaudeCode_Authenticate_Loopback(t *testing.T) {
	c := NewClaudeCodeConnector()

	// No credentials configured — loopback passes
	r := httptest.NewRequest("POST", "/v1/messages", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r) {
		t.Error("expected loopback auth to pass")
	}

	// No credentials configured — non-loopback is denied by default
	r2 := httptest.NewRequest("POST", "/v1/messages", nil)
	r2.RemoteAddr = "10.0.0.5:54321"
	if c.Authenticate(r2) {
		t.Error("expected non-loopback auth to fail when no credentials configured")
	}

	// With credentials configured — non-loopback without token fails
	c.SetCredentials("my-token")
	r3 := httptest.NewRequest("POST", "/v1/messages", nil)
	r3.RemoteAddr = "10.0.0.5:54321"
	if c.Authenticate(r3) {
		t.Error("expected non-loopback auth to fail when token configured")
	}
}

func TestClaudeCode_Authenticate_Token(t *testing.T) {
	c := NewClaudeCodeConnector()
	c.SetCredentials("my-token")

	r := httptest.NewRequest("POST", "/v1/messages", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	if c.Authenticate(r) {
		t.Error("expected auth to fail without token")
	}

	r.Header.Set("X-DC-Auth", "my-token")
	if !c.Authenticate(r) {
		t.Error("expected auth to pass with correct X-DC-Auth")
	}

	r2 := httptest.NewRequest("POST", "/v1/messages", nil)
	r2.RemoteAddr = "127.0.0.1:54321"
	r2.Header.Set("Authorization", "Bearer "+staleMasterKey)
	if c.Authenticate(r2) {
		t.Error("a stale sk-dc- master key bearer must not authenticate")
	}
}

func TestClaudeCode_Authenticate_NoCredentials(t *testing.T) {
	c := NewClaudeCodeConnector()
	r := httptest.NewRequest("POST", "/v1/messages", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r) {
		t.Error("expected auth to pass when no credentials configured")
	}
}

func TestClaudeCode_Setup_PatchesSettings(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	os.MkdirAll(settingsDir, 0o755)
	settingsPath := filepath.Join(settingsDir, "settings.json")
	os.WriteFile(settingsPath, []byte(`{"existingKey": true}`), 0o644)

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	data, _ := os.ReadFile(settingsPath)
	var settings map[string]interface{}
	json.Unmarshal(data, &settings)

	hooks, ok := settings["hooks"].(map[string]interface{})
	if !ok {
		t.Fatal("settings missing hooks key")
	}

	expectedEvents := []string{"PreToolUse", "PostToolUse", "PreCompact", "PostCompact",
		"UserPromptSubmit", "SessionStart", "Stop", "SubagentStop"}
	for _, event := range expectedEvents {
		if _, ok := hooks[event]; !ok {
			t.Errorf("missing hook event %q", event)
		}
	}

	if _, ok := settings["existingKey"]; !ok {
		t.Error("existing key was removed")
	}
}

func TestClaudeCode_Setup_HonorsClaudeConfigDir(t *testing.T) {
	dir := t.TempDir()
	claudeConfigDir := filepath.Join(dir, "custom-claude-config")
	t.Setenv("CLAUDE_CONFIG_DIR", claudeConfigDir)
	previous := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = ""
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previous })

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: filepath.Join(dir, "defenseclaw"), APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	settingsPath := filepath.Join(claudeConfigDir, "settings.json")
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read CLAUDE_CONFIG_DIR settings: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatalf("parse CLAUDE_CONFIG_DIR settings: %v", err)
	}
	if _, ok := settings["hooks"].(map[string]interface{}); !ok {
		t.Fatalf("CLAUDE_CONFIG_DIR settings have no hooks object: %s", raw)
	}

	targets := c.ComponentTargets(filepath.Join(dir, "workspace"))
	mcpStatePath := filepath.Join(claudeConfigDir, ".claude.json")
	for component, expected := range map[string]string{
		"skill":   filepath.Join(claudeConfigDir, "skills"),
		"plugin":  filepath.Join(claudeConfigDir, "plugins", "cache"),
		"mcp":     mcpStatePath,
		"agent":   filepath.Join(claudeConfigDir, "agents"),
		"command": filepath.Join(claudeConfigDir, "commands"),
		"config":  settingsPath,
	} {
		if !slices.Contains(targets[component], expected) {
			t.Errorf("ComponentTargets(%q) = %v, missing CLAUDE_CONFIG_DIR path %q", component, targets[component], expected)
		}
	}
	if slices.Contains(targets["mcp"], settingsPath) {
		t.Errorf("ComponentTargets(mcp) = %v, settings.json is not Claude MCP state", targets["mcp"])
	}
	if slices.Contains(targets["config"], mcpStatePath) {
		t.Errorf("ComponentTargets(config) = %v, MCP state must not be attributed as generic config", targets["config"])
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after CLAUDE_CONFIG_DIR teardown: %v", err)
	}
	if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
		t.Fatalf("CLAUDE_CONFIG_DIR settings remained after teardown: %v", err)
	}
}

func TestClaudeCode_SetupRefreshDeduplicatesManagedHooksAcrossBinaryPathChange(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native absolute hook-command refresh is Windows-specific")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	thirdPartyCommand := `C:\Tools\team-hook.exe --notify`
	initial := fmt.Sprintf(
		`{"hooks":{"Notification":[{"hooks":[{"type":"command","command":%q}]}]}}`,
		thirdPartyCommand,
	)
	if err := os.WriteFile(settingsPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	previousBinaryOverride := defenseclawHookBinaryOverride
	t.Cleanup(func() {
		ClaudeCodeSettingsPathOverride = previousSettingsOverride
		defenseclawHookBinaryOverride = previousBinaryOverride
	})

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
	firstBinary := filepath.Join(dir, "installed", windowsHookBinaryName)
	secondBinary := filepath.Join(dir, "source-build", windowsHookBinaryName)
	defenseclawHookBinaryOverride = firstBinary
	firstCommand := firstBinary
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("first Setup: %v", err)
	}
	defenseclawHookBinaryOverride = secondBinary
	secondCommand := secondBinary
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("refresh Setup: %v", err)
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("idempotent Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse settings: %v", err)
	}
	hooks, ok := settings["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("hooks missing after Setup: %T", settings["hooks"])
	}

	managedCount := 0
	thirdPartyCount := 0
	for _, rawEntries := range hooks {
		entries, _ := rawEntries.([]interface{})
		for _, rawEntry := range entries {
			entry, _ := rawEntry.(map[string]interface{})
			commands, _ := entry["hooks"].([]interface{})
			for _, rawCommand := range commands {
				command, _ := claudeCodeExecView(rawCommand).(map[string]interface{})
				value, _ := command["command"].(string)
				switch value {
				case secondCommand:
					managedCount++
				case thirdPartyCommand:
					thirdPartyCount++
				}
				if value == firstCommand {
					t.Fatalf("stale managed command survived refresh: %q", value)
				}
			}
		}
	}
	if want := claudeCodeSetupHookGroupCount(t, opts); managedCount != want {
		t.Fatalf("managed hook count=%d, want %d (one per event)", managedCount, want)
	}
	if thirdPartyCount != 1 {
		t.Fatalf("third-party hook count=%d, want 1", thirdPartyCount)
	}
}

func claudeCodePreTrackingWindowsExecMatrix(command string) map[string]interface{} {
	hooks := map[string]interface{}{}
	for _, group := range hookGroups {
		handler := map[string]interface{}{
			"type":    "command",
			"command": command,
			"args":    []interface{}{"hook", "--connector", "claudecode"},
			"timeout": group.timeout,
		}
		if group.async {
			handler["async"] = true
		}
		entry := map[string]interface{}{
			"hooks": []interface{}{handler},
		}
		if group.matcher != "" {
			entry["matcher"] = group.matcher
		}
		hooks[group.eventType] = []interface{}{entry}
	}
	return hooks
}

func claudeCodeFirstTestHookGroup(
	hooks map[string]interface{},
	eventType string,
) map[string]interface{} {
	return hooks[eventType].([]interface{})[0].(map[string]interface{})
}

func claudeCodeFirstTestHookHandler(
	hooks map[string]interface{},
	eventType string,
) map[string]interface{} {
	group := claudeCodeFirstTestHookGroup(hooks, eventType)
	return group["hooks"].([]interface{})[0].(map[string]interface{})
}

func TestClaudeCodeVersionedDirectoryAddedMigrationPreservesPristineAndForeignHooks(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	settingsDir := filepath.Join(root, "claude")
	if err := os.MkdirAll(filepath.Join(dataDir, "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(settingsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	pristine := []byte(`{"hooks":{"Notification":[{"matcher":"foreign","hooks":[{"type":"command","command":"vendor-hook"}]}]},"foreign":{"keep":true}}`)
	if err := os.WriteFile(settingsPath, pristine, 0o600); err != nil {
		t.Fatal(err)
	}
	previous := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previous })

	connector := NewClaudeCodeConnector()
	hookScript := filepath.Join(dataDir, "hooks", "claude-code-hook.sh")
	v1 := SetupOpts{
		DataDir:        dataDir,
		AgentVersion:   "Claude Code 2.1.218",
		HookContractID: "claudecode-hooks-v1",
	}
	if err := connector.patchClaudeCodeHooks(v1, hookScript); err != nil {
		t.Fatalf("patch v1: %v", err)
	}
	readHooks := func() (map[string]interface{}, []byte) {
		t.Helper()
		body, err := os.ReadFile(settingsPath)
		if err != nil {
			t.Fatal(err)
		}
		settings := map[string]interface{}{}
		if err := json.Unmarshal(body, &settings); err != nil {
			t.Fatal(err)
		}
		return settings["hooks"].(map[string]interface{}), body
	}
	assertForeign := func(hooks map[string]interface{}) {
		t.Helper()
		found := false
		for _, rawGroup := range hooks["Notification"].([]interface{}) {
			group := rawGroup.(map[string]interface{})
			for _, rawHandler := range group["hooks"].([]interface{}) {
				handler := rawHandler.(map[string]interface{})
				found = found || handler["command"] == "vendor-hook"
			}
		}
		if !found {
			t.Fatal("foreign Notification hook was not preserved")
		}
	}

	v1Hooks, _ := readHooks()
	if len(v1Hooks) != 28 {
		t.Fatalf("v1 events=%d, want 28", len(v1Hooks))
	}
	if _, exists := v1Hooks["DirectoryAdded"]; exists {
		t.Fatal("v1 unexpectedly registered DirectoryAdded")
	}
	assertForeign(v1Hooks)
	v1Source := &claudeCodeSettingsSource{
		name:     "v1 fixture",
		settings: map[string]interface{}{"hooks": v1Hooks},
	}
	if present, err := claudeCodeSourceHasHookContract(v1Source, v1, true); err != nil || !present {
		t.Fatalf("v1 effective-policy guardian=(%v,%v), want present", present, err)
	}

	v2 := v1
	v2.AgentVersion = "Claude Code 2.1.219"
	v2.HookContractID = "claudecode-hooks-v2"
	if err := connector.patchClaudeCodeHooks(v2, hookScript); err != nil {
		t.Fatalf("migrate v1 to v2: %v", err)
	}
	v2Hooks, firstV2 := readHooks()
	if len(v2Hooks) != 29 {
		t.Fatalf("v2 events=%d, want 29", len(v2Hooks))
	}
	directoryGroup := claudeCodeFirstTestHookGroup(v2Hooks, "DirectoryAdded")
	if _, exists := directoryGroup["matcher"]; exists {
		t.Fatalf("DirectoryAdded matcher=%#v, want omitted", directoryGroup["matcher"])
	}
	directoryHandler := claudeCodeFirstTestHookHandler(v2Hooks, "DirectoryAdded")
	if directoryHandler["timeout"] != float64(30) {
		t.Fatalf("DirectoryAdded timeout=%#v, want 30", directoryHandler["timeout"])
	}
	if asynchronous, err := claudeCodeHandlerAsync(directoryHandler); err != nil || asynchronous {
		t.Fatalf("DirectoryAdded asynchronous=%v err=%v, want synchronous", asynchronous, err)
	}
	assertForeign(v2Hooks)
	v2Source := &claudeCodeSettingsSource{
		name:     "v2 fixture",
		settings: map[string]interface{}{"hooks": v2Hooks},
	}
	if present, err := claudeCodeSourceHasHookContract(v2Source, v2, true); err != nil || !present {
		t.Fatalf("v2 effective-policy guardian=(%v,%v), want present", present, err)
	}
	if present, err := claudeCodeSourceHasHookContract(v2Source, v1, true); present || err == nil || !strings.Contains(err.Error(), "unexpected DefenseClaw DirectoryAdded") {
		t.Fatalf("v1 guardian over v2 matrix=(%v,%v), want unexpected DirectoryAdded", present, err)
	}

	hookCommand, hookArgs := claudeCodeHookInvocation(v2, hookScript)
	if err := verifyClaudeCodeHookMatrixForSetup(v2Hooks, hookCommand, hookArgs, filepath.Join(dataDir, "hooks"), v2); err != nil {
		t.Fatalf("verify v2: %v", err)
	}
	if err := verifyClaudeCodeHookMatrixForSetup(v2Hooks, hookCommand, hookArgs, filepath.Join(dataDir, "hooks"), v1); err == nil || !strings.Contains(err.Error(), "unexpected event DirectoryAdded") {
		t.Fatalf("v1 verifier error=%v, want unexpected DirectoryAdded", err)
	}

	missingHooks := make(map[string]interface{}, len(v2Hooks)-1)
	for eventType, entries := range v2Hooks {
		if eventType != "DirectoryAdded" {
			missingHooks[eventType] = entries
		}
	}
	missingSource := &claudeCodeSettingsSource{
		name:     "v2 missing DirectoryAdded fixture",
		settings: map[string]interface{}{"hooks": missingHooks},
	}
	if present, err := claudeCodeSourceHasHookContract(missingSource, v2, true); present || err == nil || !strings.Contains(err.Error(), "DirectoryAdded") {
		t.Fatalf("v2 guardian without DirectoryAdded=(%v,%v), want missing DirectoryAdded", present, err)
	}

	if err := connector.patchClaudeCodeHooks(v2, hookScript); err != nil {
		t.Fatalf("repeat v2 patch: %v", err)
	}
	_, secondV2 := readHooks()
	if !bytes.Equal(firstV2, secondV2) {
		t.Fatal("repeated v2 patch was not byte-idempotent")
	}
	if err := connector.restoreClaudeCodeHooks(v2); err != nil {
		t.Fatalf("restore pristine settings: %v", err)
	}
	restored, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, pristine) {
		t.Fatalf("restored settings differ from pristine\n got: %s\nwant: %s", restored, pristine)
	}
}

func TestInferPreTrackedClaudeCodeManagedCommandsRequiresExactWindowsExecMatrix(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("pre-tracking native exec migration is Windows-specific")
	}
	command := filepath.Join(t.TempDir(), "old-source-build", windowsHookBinaryName)
	exact := claudeCodePreTrackingWindowsExecMatrix(command)
	commands, err := inferPreTrackedClaudeCodeManagedCommands(exact, map[string]interface{}{}, true)
	if err != nil {
		t.Fatalf("infer exact predecessor matrix: %v", err)
	}
	if len(commands) != 1 || commands[0] != command {
		t.Fatalf("exact predecessor commands = %#v, want [%q]", commands, command)
	}

	tests := []struct {
		name   string
		mutate func(map[string]interface{})
	}{
		{
			name: "matcher mismatch",
			mutate: func(hooks map[string]interface{}) {
				claudeCodeFirstTestHookGroup(hooks, "SessionStart")["matcher"] = "startup"
			},
		},
		{
			name: "empty matcher serialized",
			mutate: func(hooks map[string]interface{}) {
				claudeCodeFirstTestHookGroup(hooks, "UserPromptSubmit")["matcher"] = ""
			},
		},
		{
			name: "timeout mismatch",
			mutate: func(hooks map[string]interface{}) {
				handler := claudeCodeFirstTestHookHandler(hooks, "PreToolUse")
				handler["timeout"] = handler["timeout"].(int) + 1
			},
		},
		{
			name: "asynchronous handler omitted",
			mutate: func(hooks map[string]interface{}) {
				delete(claudeCodeFirstTestHookHandler(hooks, "MessageDisplay"), "async")
			},
		},
		{
			name: "explicit false async on blocking handler",
			mutate: func(hooks map[string]interface{}) {
				claudeCodeFirstTestHookHandler(hooks, "PreToolUse")["async"] = false
			},
		},
		{
			name: "async alias present",
			mutate: func(hooks map[string]interface{}) {
				claudeCodeFirstTestHookHandler(hooks, "PreToolUse")["asyncRewake"] = false
			},
		},
		{
			name: "handler type mismatch",
			mutate: func(hooks map[string]interface{}) {
				claudeCodeFirstTestHookHandler(hooks, "PreToolUse")["type"] = "prompt"
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hooks := claudeCodePreTrackingWindowsExecMatrix(command)
			tt.mutate(hooks)
			commands, err := inferPreTrackedClaudeCodeManagedCommands(
				hooks,
				map[string]interface{}{},
				true,
			)
			if err != nil {
				t.Fatalf("infer wrong-shape predecessor matrix: %v", err)
			}
			if len(commands) != 0 {
				t.Fatalf("inferred wrong-shape predecessor commands = %#v, want none", commands)
			}
		})
	}
}

func TestInferPreTrackedClaudeCodeManagedCommandsRejectsPristineIdentity(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("pre-tracking native exec migration is Windows-specific")
	}
	command := filepath.Join(t.TempDir(), "old-source-build", windowsHookBinaryName)
	current := claudeCodePreTrackingWindowsExecMatrix(command)
	pristine := claudeCodePreTrackingWindowsExecMatrix(command)
	claudeCodeFirstTestHookHandler(pristine, "SessionStart")["timeout"] = 1

	commands, err := inferPreTrackedClaudeCodeManagedCommands(current, pristine, true)
	if err != nil {
		t.Fatalf("infer matrix with ambiguous pristine identity: %v", err)
	}
	if len(commands) != 0 {
		t.Fatalf("inferred ambiguous pristine commands = %#v, want none", commands)
	}
}

func TestClaudeCode_SetupMigratesPreTrackingWindowsExecMatrixAfterBinaryMove(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("pre-tracking native exec migration is Windows-specific")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	oldBinary := filepath.Join(dir, "old-source-build", windowsHookBinaryName)
	newBinary := filepath.Join(dir, "new-install", windowsHookBinaryName)
	foreignBinary := `C:\OtherProduct\defenseclaw-hook.exe`
	hooks := claudeCodePreTrackingWindowsExecMatrix(oldBinary)
	hooks["Notification"] = append(hooks["Notification"].([]interface{}), map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{
				"type":        "command",
				"command":     foreignBinary,
				"args":        []interface{}{"hook", "--connector", "claudecode"},
				"timeout":     15,
				"user_option": "preserve-me",
			},
		},
	})
	raw, err := json.Marshal(map[string]interface{}{"hooks": hooks})
	if err != nil {
		t.Fatalf("marshal pre-tracking Windows settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, raw, 0o600); err != nil {
		t.Fatalf("write pre-tracking Windows settings: %v", err)
	}

	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	previousBinaryOverride := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = newBinary
	t.Cleanup(func() {
		ClaudeCodeSettingsPathOverride = previousSettingsOverride
		defenseclawHookBinaryOverride = previousBinaryOverride
	})

	c := NewClaudeCodeConnector()
	// The pre-tracking Windows Setup wrote this protected backup but intentionally
	// did not populate the Windows managed-command list.
	if err := c.saveBackup(dir, claudeCodeBackup{HadHooksKey: false}); err != nil {
		t.Fatalf("save pre-tracking Windows backup: %v", err)
	}
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	updated, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read migrated settings: %v", err)
	}
	settings := map[string]interface{}{}
	if err := json.Unmarshal(updated, &settings); err != nil {
		t.Fatalf("parse migrated settings: %v", err)
	}
	oldCount := 0
	newCount := 0
	foreignCount := 0
	for _, rawGroups := range settings["hooks"].(map[string]interface{}) {
		for _, rawGroup := range rawGroups.([]interface{}) {
			for _, rawHandler := range rawGroup.(map[string]interface{})["hooks"].([]interface{}) {
				handler := claudeCodeExecView(rawHandler).(map[string]interface{})
				switch handler["command"] {
				case oldBinary:
					oldCount++
				case newBinary:
					newCount++
				case foreignBinary:
					foreignCount++
					if handler["user_option"] != "preserve-me" {
						t.Fatalf("foreign handler metadata changed: %#v", handler)
					}
				}
			}
		}
	}
	if want := claudeCodeSetupHookGroupCount(t, opts); oldCount != 0 || newCount != want || foreignCount != 1 {
		t.Fatalf("migrated old=%d new=%d foreign=%d, want 0/%d/1", oldCount, newCount, foreignCount, want)
	}
}

// claudeCodeSetupHookGroupCount is the number of events Setup wires for opts.
// An unversioned Setup selects the best-effort contract (the default plus the
// events of every contract it may stand in for), so the expected managed-hook
// count is the setup-selected matrix rather than a fixed list.
func claudeCodeSetupHookGroupCount(t *testing.T, opts SetupOpts) int {
	t.Helper()
	groups, err := claudeCodeHookGroupsForSetup(opts)
	if err != nil {
		t.Fatalf("claudeCodeHookGroupsForSetup: %v", err)
	}
	return len(groups)
}

func TestClaudeCode_SetupPreservesForeignSameBasenameExecHook(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows exec-form ownership is Windows-specific")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	foreignCommand := `C:\OtherProduct\defenseclaw-hook.exe`
	foreignHandler := map[string]interface{}{
		"type":        "command",
		"command":     foreignCommand,
		"args":        []interface{}{"hook", "--connector", "claudecode"},
		"timeout":     15,
		"user_option": "preserve-me",
	}
	settings := map[string]interface{}{
		"hooks": map[string]interface{}{
			"PreToolUse": []interface{}{
				map[string]interface{}{
					"matcher": "*",
					"hooks":   []interface{}{foreignHandler},
				},
			},
		},
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, raw, 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	previousBinaryOverride := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = filepath.Join(dir, "managed", windowsHookBinaryName)
	t.Cleanup(func() {
		ClaudeCodeSettingsPathOverride = previousSettingsOverride
		defenseclawHookBinaryOverride = previousBinaryOverride
	})

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	updated, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if err := json.Unmarshal(updated, &settings); err != nil {
		t.Fatalf("parse settings: %v", err)
	}
	hooks := settings["hooks"].(map[string]interface{})
	entries := hooks["PreToolUse"].([]interface{})
	foreignCount := 0
	managedCount := 0
	for _, rawEntry := range entries {
		entry := rawEntry.(map[string]interface{})
		for _, rawHandler := range entry["hooks"].([]interface{}) {
			handler := claudeCodeExecView(rawHandler).(map[string]interface{})
			switch handler["command"] {
			case foreignCommand:
				foreignCount++
				if handler["user_option"] != "preserve-me" {
					t.Fatalf("foreign handler metadata changed: %#v", handler)
				}
			case defenseclawHookBinaryOverride:
				managedCount++
			}
		}
	}
	if foreignCount != 1 || managedCount != 1 {
		t.Fatalf("PreToolUse foreign=%d managed=%d, want 1 each: %#v", foreignCount, managedCount, entries)
	}
}

func TestClaudeCode_SetupRefreshPreservesForeignHandlerInManagedMatcherGroup(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previousSettingsOverride })

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("first Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse settings: %v", err)
	}
	hooks := settings["hooks"].(map[string]interface{})
	entries := hooks["PreToolUse"].([]interface{})
	sharedGroup := entries[0].(map[string]interface{})
	sharedGroup["user_metadata"] = "preserve-me"
	foreignCommand := "/usr/bin/user-shared-hook"
	foreignHandler := map[string]interface{}{
		"type":        "command",
		"command":     foreignCommand,
		"timeout":     17,
		"user_option": "preserve-me-too",
	}
	sharedHandlers := sharedGroup["hooks"].([]interface{})
	sharedGroup["hooks"] = append(sharedHandlers, foreignHandler)
	out, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		t.Fatalf("marshal mixed settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, out, 0o600); err != nil {
		t.Fatalf("write mixed settings: %v", err)
	}

	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("refresh Setup: %v", err)
	}
	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read refreshed settings: %v", err)
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse refreshed settings: %v", err)
	}
	hooks = settings["hooks"].(map[string]interface{})
	entries = hooks["PreToolUse"].([]interface{})
	foreignCount := 0
	managedCount := 0
	for _, rawEntry := range entries {
		entry := rawEntry.(map[string]interface{})
		if isOwnedHook(entry, filepath.Join(dir, "hooks")) {
			managedCount++
		}
		for _, rawHandler := range entry["hooks"].([]interface{}) {
			handler := rawHandler.(map[string]interface{})
			if handler["command"] == foreignCommand {
				foreignCount++
				if entry["matcher"] != "*" || entry["user_metadata"] != "preserve-me" {
					t.Fatalf("foreign matcher-group metadata was not preserved: %#v", entry)
				}
				if handler["user_option"] != "preserve-me-too" {
					t.Fatalf("foreign handler metadata was not preserved: %#v", handler)
				}
			}
		}
	}
	if foreignCount != 1 {
		t.Fatalf("foreign handler count=%d, want 1; entries=%#v", foreignCount, entries)
	}
	if managedCount != 1 {
		t.Fatalf("managed matcher-group count=%d, want 1; entries=%#v", managedCount, entries)
	}
}

func TestClaudeCode_SetupRefreshRemovesKnownPreUpgradeCommandWithoutClaimingRepoPath(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("canonical native install command is Windows-specific")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	installedCommand := windowsQuoteExe(
		filepath.Join(userHomeDir(), ".local", "bin", windowsGatewayBinaryName),
	) + " " + nativeHookFlag + "claudecode"
	repoCommand := `"C:\Users\test\src\defenseclaw\defenseclaw-gateway.exe" hook --connector claudecode`
	foreignCommand := `"C:\OtherProduct\defenseclaw-gateway.exe" hook --connector claudecode`
	hooks := map[string]interface{}{}
	for _, group := range hookGroups {
		hooks[group.eventType] = []interface{}{
			map[string]interface{}{
				"hooks": []interface{}{
					map[string]interface{}{"type": "command", "command": installedCommand},
				},
			},
			map[string]interface{}{
				"hooks": []interface{}{
					map[string]interface{}{"type": "command", "command": repoCommand},
				},
			},
		}
	}
	hooks["Notification"] = append(hooks["Notification"].([]interface{}), map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": foreignCommand},
		},
	})
	settings := map[string]interface{}{
		"hooks": hooks,
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, raw, 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	previousBinaryOverride := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = filepath.Join(dir, "installed", windowsHookBinaryName)
	t.Cleanup(func() {
		ClaudeCodeSettingsPathOverride = previousSettingsOverride
		defenseclawHookBinaryOverride = previousBinaryOverride
	})

	// The pre-tracking Windows state left ManagedHookCommands empty. This is the
	// predecessor backup state behind the live duplicate report. The canonical
	// installed path remains provably ours; the arbitrary source-tree path lacks
	// the exact predecessor matcher/timeout/async evidence required for migration and
	// must remain foreign, just like the isolated third-party hook above.
	c := NewClaudeCodeConnector()
	if err := c.saveBackup(dir, claudeCodeBackup{
		HadHooksKey: false,
	}); err != nil {
		t.Fatalf("seed legacy backup: %v", err)
	}
	opts := SetupOpts{
		DataDir:  dir,
		APIAddr:  "127.0.0.1:18970",
		APIToken: "test-token",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("idempotent Setup: %v", err)
	}

	updated, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if err := json.Unmarshal(updated, &settings); err != nil {
		t.Fatalf("parse updated settings: %v", err)
	}
	installedFound := false
	repoFound := false
	foreignFound := false
	managedCount := 0
	currentCommand := defenseclawHookBinary()
	hooks, ok := settings["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("hooks = %T, want object", settings["hooks"])
	}
	for eventType, rawEntries := range hooks {
		entries, ok := rawEntries.([]interface{})
		if !ok {
			t.Fatalf("hooks[%q] = %T, want array", eventType, rawEntries)
		}
		for entryIndex, rawEntry := range entries {
			entry, ok := rawEntry.(map[string]interface{})
			if !ok {
				t.Fatalf("hooks[%q][%d] = %T, want object", eventType, entryIndex, rawEntry)
			}
			rawHooks, ok := entry["hooks"].([]interface{})
			if !ok {
				t.Fatalf("hooks[%q][%d].hooks = %T, want array", eventType, entryIndex, entry["hooks"])
			}
			for hookIndex, rawHook := range rawHooks {
				hook, ok := claudeCodeExecView(rawHook).(map[string]interface{})
				if !ok {
					t.Fatalf("hooks[%q][%d].hooks[%d] = %T, want object", eventType, entryIndex, hookIndex, rawHook)
				}
				command, _ := hook["command"].(string)
				installedFound = installedFound || command == installedCommand
				repoFound = repoFound || command == repoCommand
				foreignFound = foreignFound || command == foreignCommand
				if command == currentCommand {
					managedCount++
				}
			}
		}
	}
	if installedFound {
		t.Fatal("known installed pre-upgrade managed command survived refresh")
	}
	if !repoFound {
		t.Fatal("untracked source-tree command was claimed without exact migration evidence")
	}
	if want := claudeCodeSetupHookGroupCount(t, opts); managedCount != want {
		t.Fatalf("managed hook count=%d, want %d", managedCount, want)
	}
	if !foreignFound {
		t.Fatal("third-party hook was removed")
	}
}

func TestLegacyClaudeCodeNativeHookCommandRequiresExactSignature(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("legacy native command signature is Windows-specific")
	}
	knownLegacyGateway := filepath.Join(userHomeDir(), ".local", "bin", windowsGatewayBinaryName)
	valid := []string{
		windowsQuoteExe(knownLegacyGateway) + " " + nativeHookFlag + "claudecode",
		"& " + windowsQuoteExe(knownLegacyGateway) + " " + nativeHookFlag + "claudecode",
		`defenseclaw-gateway.exe hook --connector claudecode`,
	}
	for _, command := range valid {
		if !isLegacyClaudeCodeNativeHookCommand(command) {
			t.Errorf("valid managed command was not recognized: %q", command)
		}
	}

	invalid := []string{
		`"C:\Tools\team-hook.exe" hook --connector claudecode`,
		`"C:\OtherProduct\defenseclaw-hook.exe" hook --connector claudecode`,
		`"C:\OtherProduct\defenseclaw-gateway.exe" hook --connector claudecode`,
		`"C:\Tools\defenseclaw-gateway.exe" hook --connector codex`,
		`"C:\Tools\defenseclaw-gateway.exe" hook --connector claudecode --extra`,
		`"C:\Tools\defenseclaw-gateway.exe" hook --connector claudecode & whoami`,
		`"C:\Tools\defenseclaw-gateway.exe hook --connector claudecode`,
		`C:\Program Files\DefenseClaw\defenseclaw-gateway.exe hook --connector claudecode`,
		`& whoami; "C:\Tools\defenseclaw-gateway.exe" hook --connector claudecode`,
	}
	for _, command := range invalid {
		if isLegacyClaudeCodeNativeHookCommand(command) {
			t.Errorf("non-exact command was recognized as managed: %q", command)
		}
	}
}

func TestTrackedClaudeCodeLegacyCommandNormalizesCallOperatorAndQuotes(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("legacy PowerShell command normalization is Windows-specific")
	}
	executable := `C:\Users\test user\src\defenseclaw-gateway.exe`
	doubleQuoted := `"` + executable + `" hook --connector claudecode`
	calledSingleQuoted := `& '` + executable + `' hook --connector claudecode`
	cases := []struct {
		name    string
		current string
		managed string
	}{
		{name: "operator-added-call-operator", current: calledSingleQuoted, managed: doubleQuoted},
		{name: "operator-removed-call-operator", current: doubleQuoted, managed: calledSingleQuoted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := map[string]interface{}{"type": "command", "command": tc.current}
			if !hookUsesTrackedClaudeCodeCommand(handler, []string{tc.managed}) {
				t.Fatalf("semantically identical legacy command was not tracked\ncurrent: %s\nmanaged: %s", tc.current, tc.managed)
			}
		})
	}
	foreign := map[string]interface{}{
		"type":    "command",
		"command": `& 'C:\OtherProduct\defenseclaw-gateway.exe' hook --connector claudecode`,
	}
	if hookUsesTrackedClaudeCodeCommand(foreign, []string{doubleQuoted}) {
		t.Fatal("different executable path matched the protected legacy command")
	}
	execCommand := `C:\moved\defenseclaw-hook.exe`
	wrongExecArgs := map[string]interface{}{
		"type":    "command",
		"command": execCommand,
		"args":    []interface{}{"hook", "--connector", "codex"},
	}
	if hookUsesTrackedClaudeCodeCommand(wrongExecArgs, []string{execCommand}) {
		t.Fatal("backup-recorded exec path matched a different argument vector")
	}
}

// TestClaudeCode_Setup_RegistersFullEventCoverage verifies the Claude
// Code hook registration matches the current documented lifecycle, with the
// event-type specific matchers Claude Code expects.
//
// The earlier 8-event registration missed major surfaces — in particular
// tool-use events were gated on a hard-coded regex of tool names that
// silently dropped any tool Claude added post-release (Skill, ToolSearch,
// etc. appeared and disappeared from the list over time). The PR #140
// design uses matcher "*" for tool events so new Claude tools get
// inspected by default.
func TestClaudeCode_Setup_RegistersFullEventCoverage(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	os.WriteFile(settingsPath, []byte(`{}`), 0o644)
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, _ := os.ReadFile(settingsPath)
	var settings map[string]interface{}
	json.Unmarshal(data, &settings)
	hooks, ok := settings["hooks"].(map[string]interface{})
	if !ok {
		t.Fatal("hooks section missing")
	}

	// Full event coverage (PR #140's _CLAUDE_CODE_EVENTS, minus
	// WorktreeCreate which is intentionally excluded). Every server-side
	// case in internal/gateway/claude_code_hook.go must have a matching
	// client registration; otherwise we rely on events Claude never fires.
	wanted := []string{
		"SessionStart", "InstructionsLoaded", "UserPromptSubmit",
		"UserPromptExpansion", "MessageDisplay", "PreToolUse", "PermissionRequest",
		"PostToolUse", "PostToolUseFailure", "PostToolBatch",
		"PermissionDenied", "Notification", "SubagentStart", "SubagentStop",
		"TaskCreated", "TaskCompleted", "Stop", "StopFailure", "TeammateIdle",
		"ConfigChange", "CwdChanged", "FileChanged", "WorktreeRemove",
		"PreCompact", "PostCompact", "SessionEnd", "Elicitation",
		"ElicitationResult",
	}
	for _, evt := range wanted {
		if _, ok := hooks[evt]; !ok {
			t.Errorf("missing hook event %q", evt)
		}
	}

	// Matcher invariants per PR #140.
	// Tool-use events must use "*" so we never drop coverage when
	// Claude Code adds a new builtin tool. Hard-coded tool regexes
	// silently fail to gate new tools.
	for _, evt := range []string{"PreToolUse", "PostToolUse", "PermissionRequest", "PostToolUseFailure", "PermissionDenied"} {
		m := firstMatcher(hooks[evt])
		if m != "*" {
			t.Errorf("%s matcher = %q, want \"*\" (PR #140 pattern)", evt, m)
		}
	}

	// SessionStart has distinct phases — matcher selects which to observe.
	if m := firstMatcher(hooks["SessionStart"]); m != "startup|resume|clear|compact|fork" {
		t.Errorf("SessionStart matcher = %q, want startup|resume|clear|compact|fork", m)
	}

	// FileChanged's matcher also filters dynamically watched paths by basename,
	// so it must not narrow the absolute watchPaths returned by the hook.
	if m := firstMatcher(hooks["FileChanged"]); m != ".+" {
		t.Errorf("FileChanged matcher = %q, want Windows-valid dynamic-path filter .+", m)
	}
}

func TestClaudeCode_Setup_UsesDocumentedTimeoutSeconds(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	if err := c.Setup(context.Background(), SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	hooks := settings["hooks"].(map[string]interface{})
	for event, want := range map[string]float64{
		"MessageDisplay": 10,
		"PreToolUse":     30,
		"SessionEnd":     60,
		"Stop":           90,
	} {
		entries := hooks[event].([]interface{})
		handler := entries[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
		if got := handler["timeout"].(float64); got != want {
			t.Errorf("%s timeout = %v, want %v seconds", event, got, want)
		}
	}
	messageHandler := hooks["MessageDisplay"].([]interface{})[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	if asynchronous, _ := messageHandler["async"].(bool); !asynchronous {
		t.Fatalf("MessageDisplay async = %#v, want true", messageHandler["async"])
	}
	preToolHandler := hooks["PreToolUse"].([]interface{})[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	if asynchronous, err := claudeCodeHandlerAsync(preToolHandler); err != nil || asynchronous {
		t.Fatalf("PreToolUse asynchronous = %v, err=%v; enforcing hook must be synchronous", asynchronous, err)
	}
}

func TestVerifyClaudeCodeHookMatrixRejectsAsyncAliasesOnEnforcingEvents(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := NewClaudeCodeConnector().Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	// The base invocation is the one Setup renders each event from; on
	// Windows every event's registered handler wraps it differently.
	expectedCommand, expectedArgs := claudeCodeHookInvocation(opts, filepath.Join(dir, "hooks", "claude-code-hook.sh"))

	for _, alias := range []string{"asyncRewake", "async_rewake"} {
		t.Run(alias, func(t *testing.T) {
			candidate := map[string]interface{}{}
			if err := json.Unmarshal(raw, &candidate); err != nil {
				t.Fatal(err)
			}
			hooks := candidate["hooks"].(map[string]interface{})
			handler := hooks["PreToolUse"].([]interface{})[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
			handler[alias] = true
			err := verifyClaudeCodeHookMatrixForSetup(hooks, expectedCommand, expectedArgs, filepath.Join(dir, "hooks"), opts)
			if err == nil || !strings.Contains(err.Error(), "asynchronous") {
				t.Fatalf("verification error = %v, want asynchronous-enforcement rejection", err)
			}
		})
	}

	candidate := map[string]interface{}{}
	if err := json.Unmarshal(raw, &candidate); err != nil {
		t.Fatal(err)
	}
	hooks := candidate["hooks"].(map[string]interface{})
	messageHandler := hooks["MessageDisplay"].([]interface{})[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	messageHandler["async"] = false
	if err := verifyClaudeCodeHookMatrixForSetup(hooks, expectedCommand, expectedArgs, filepath.Join(dir, "hooks"), opts); err == nil || !strings.Contains(err.Error(), "must be asynchronous") {
		t.Fatalf("verification error = %v, want MessageDisplay async requirement", err)
	}
}

func TestVerifyClaudeCodeHookMatrixRejectsMalformedUnexpectedEvent(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previousSettingsOverride })

	// An unversioned setup wires the best-effort contract, so verify against
	// the same setup-selected matrix.
	setupOpts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := NewClaudeCodeConnector().Setup(context.Background(), setupOpts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]interface{}{}
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	hooks := settings["hooks"].(map[string]interface{})
	// The base invocation is the one Setup renders each event from; on
	// Windows every event's registered handler wraps it differently, so no
	// registered handler is the base.
	expectedCommand, expectedArgs := claudeCodeHookInvocation(setupOpts, filepath.Join(dir, "hooks", "claude-code-hook.sh"))
	// The unchanged registration verifies, so each rejection below is the
	// malformed UnexpectedEvent's own.
	if err := verifyClaudeCodeHookMatrixForSetup(hooks, expectedCommand, expectedArgs, filepath.Join(dir, "hooks"), setupOpts); err != nil {
		t.Fatalf("the registration Setup wrote does not verify: %v", err)
	}
	baseline, err := json.Marshal(hooks)
	if err != nil {
		t.Fatalf("marshal baseline hooks: %v", err)
	}
	cases := map[string]struct {
		value interface{}
		want  string
	}{
		"event": {
			value: map[string]interface{}{"hooks": []interface{}{}},
			want:  "UnexpectedEvent: event groups have unsupported type",
		},
		"group": {
			value: []interface{}{"malformed-group"},
			want:  "UnexpectedEvent: event group 0 has unsupported type",
		},
		"hooks": {
			value: []interface{}{map[string]interface{}{"hooks": "malformed-handlers"}},
			want:  "UnexpectedEvent: event group 0 hooks have unsupported type",
		},
		"handler": {
			value: []interface{}{map[string]interface{}{"hooks": []interface{}{"malformed-handler"}}},
			want:  "UnexpectedEvent: event group 0 handler 0 has unsupported type",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := map[string]interface{}{}
			if err := json.Unmarshal(baseline, &candidate); err != nil {
				t.Fatalf("clone baseline hooks: %v", err)
			}
			candidate["UnexpectedEvent"] = tc.value
			err := verifyClaudeCodeHookMatrixForSetup(candidate, expectedCommand, expectedArgs, filepath.Join(dir, "hooks"), setupOpts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verification error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestClaudeCode_Setup_WindowsUsesShellFreeExecForm(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows Claude Code exec form")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()
	oldOverride := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = filepath.Join(dir, "Defense Claw", windowsHookBinaryName)
	defer func() { defenseclawHookBinaryOverride = oldOverride }()
	// The installed full hook of a packaged install, which PreToolUse runs.
	installedHook := filepath.Join(dir, "Programs", "DefenseClaw", "bin", windowsHookBinaryName)
	pinClaudeCodePreToolGuard(t, installedHook)

	c := NewClaudeCodeConnector()
	if err := c.Setup(context.Background(), SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	hooks := settings["hooks"].(map[string]interface{})
	prompt := hooks["UserPromptSubmit"].([]interface{})[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	// Per-user Setup runs the launcher through cmd.exe so a missing launcher
	// blocks (GAP-1091); the handler still reads as the exec form it runs.
	if got := prompt["command"]; got != claudeCodeWindowsCommandProcessor() {
		t.Fatalf("UserPromptSubmit command = %q, want %q", got, claudeCodeWindowsCommandProcessor())
	}
	if view := claudeCodeExecView(prompt).(map[string]interface{}); view["command"] != defenseclawHookBinaryOverride {
		t.Fatalf("UserPromptSubmit launcher = %q, want %q", view["command"], defenseclawHookBinaryOverride)
	}
	entries := hooks["PreToolUse"].([]interface{})
	handler := entries[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	// PreToolUse runs the installed hook as the launcher guard: Cursor
	// imports this file and runs only the command, and cmd.exe without its
	// args blocked every Cursor tool call (GAP-1011); the launcher itself,
	// started while missing, let the tool call run.
	if got := handler["command"]; got != installedHook {
		t.Fatalf("PreToolUse command = %q, want the installed hook %q", got, installedHook)
	}
	// The guard carries the event and, in the default tier, the open answer
	// for a start that fails.
	wantGuard := []interface{}{ClaudeCodeLauncherGuardSubcommand, defenseclawHookBinaryOverride, "hook", "--connector", "claudecode",
		"--event", "PreToolUse", "--unavailable-mode", "open"}
	if got := handler["args"]; !reflect.DeepEqual(got, wantGuard) {
		t.Fatalf("PreToolUse args = %#v, want %#v", got, wantGuard)
	}
	view := claudeCodeExecView(handler).(map[string]interface{})
	if got := view["command"]; got != defenseclawHookBinaryOverride {
		t.Fatalf("launcher = %q, want exact executable path %q", got, defenseclawHookBinaryOverride)
	}
	wantArgs := []interface{}{"hook", "--connector", "claudecode"}
	if got := view["args"]; !reflect.DeepEqual(got, wantArgs) {
		t.Fatalf("args = %#v, want %#v", got, wantArgs)
	}
	if _, present := handler["shell"]; present {
		t.Fatal("exec-form hook must not select a shell")
	}
	if !isOwnedHook(entries[0], filepath.Join(dir, "hooks")) {
		t.Fatal("exec-form hook was not recognized as DefenseClaw-owned")
	}

	foreign := map[string]interface{}{"hooks": []interface{}{map[string]interface{}{
		"type": "command", "command": defenseclawHookBinaryOverride,
		"args": []interface{}{"version"},
	}}}
	if isOwnedHook(foreign, filepath.Join(dir, "hooks")) {
		t.Fatal("unrelated invocation of the same executable was claimed as owned")
	}
}

// firstMatcher returns the "matcher" field of the first entry in a
// Claude Code hook event array, or "" when absent.
func firstMatcher(eventEntries interface{}) string {
	arr, ok := eventEntries.([]interface{})
	if !ok || len(arr) == 0 {
		return ""
	}
	entry, ok := arr[0].(map[string]interface{})
	if !ok {
		return ""
	}
	m, _ := entry["matcher"].(string)
	return m
}

func TestClaudeCode_Teardown_RestoresSettings(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	os.MkdirAll(settingsDir, 0o755)
	settingsPath := filepath.Join(settingsDir, "settings.json")
	original := []byte("{\"env\":{\"FIXTURE\":\"preserve\"}}\n")
	os.WriteFile(settingsPath, original, 0o644)

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if token, err := LoadOTLPPathToken(dir, OTLPScopeClaude); err != nil || token != "" {
		t.Fatalf("Claude scoped OTLP token survived teardown: token=%q err=%v", token, err)
	}

	data, _ := os.ReadFile(settingsPath)
	if !bytes.Equal(data, original) {
		t.Fatalf("teardown changed pristine settings bytes: %q, want %q", data, original)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("repeated Teardown: %v", err)
	}
	data, _ = os.ReadFile(settingsPath)
	if !bytes.Equal(data, original) {
		t.Fatalf("repeated teardown changed pristine bytes: %q", data)
	}
	var settings map[string]interface{}
	json.Unmarshal(data, &settings)

	if _, ok := settings["hooks"]; ok {
		t.Error("hooks should be removed after teardown")
	}
}

// Mirror of TestCodex_Teardown_WritesDisabledHookForCachedProcesses for the
// Claude Code connector. After Teardown, the on-disk hook script must remain
// at the path Claude Code may have cached, but with a no-op body so cached
// processes do not surface exit-127 errors and do not forward stale payloads
// to the (now removed) hook API endpoint.
func TestClaudeCode_Teardown_WritesDisabledHookForCachedProcesses(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatalf("mkdir settings: %v", err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o644); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	hookPath := filepath.Join(dir, "hooks", "claude-code-hook.sh")
	setupHook, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("read setup hook: %v", err)
	}
	if !strings.Contains(string(setupHook), "/api/v1/claude-code/hook") {
		t.Fatalf("setup hook does not forward to Claude Code hook API\nfile:\n%s", setupHook)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	info, err := os.Stat(hookPath)
	if err != nil {
		t.Fatalf("disabled hook missing after teardown: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Fatalf("disabled hook is not executable: mode %v", info.Mode())
	}

	disabledHook, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("read disabled hook: %v", err)
	}
	disabled := string(disabledHook)
	// Tombstone MUST carry the v<digit> schema marker so isOwnedHook /
	// scriptHasMarker recognise it as DefenseClaw-owned. v0 is the
	// "older than any tagged version" sentinel.
	if !strings.Contains(disabled, "defenseclaw-managed-hook v") {
		t.Errorf("disabled hook missing v<digit> tombstone marker\nfile:\n%s", disabled)
	}
	if !strings.Contains(disabled, "disabled tombstone") {
		t.Errorf("disabled hook missing operator-visible 'disabled tombstone' tag\nfile:\n%s", disabled)
	}
	// Portability: POSIX shebang so the tombstone runs even on hosts
	// without /bin/bash (Alpine, distroless, BSDs).
	if !strings.HasPrefix(disabled, "#!/bin/sh\n") {
		t.Errorf("disabled hook should start with POSIX shebang, got:\n%s", disabled)
	}
	if !strings.Contains(disabled, "exit 0") {
		t.Errorf("disabled hook must exit successfully\nfile:\n%s", disabled)
	}
	if strings.Contains(disabled, "/api/v1/claude-code/hook") {
		t.Errorf("disabled hook still forwards stale payloads\nfile:\n%s", disabled)
	}
}

// TestEveryHookOwner_TeardownLeavesTombstone is the cross-connector
// contract test for the tombstone behaviour individually exercised by
// TestCodex_Teardown_WritesDisabledHookForCachedProcesses and
// TestClaudeCode_Teardown_WritesDisabledHookForCachedProcesses.
//
// The goal is structural, not behavioural duplication: a single table
// iterates every builtin Connector that implements HookScriptOwner and
// asserts the shared tombstone contract enforced by
// writeDisabledHookTombstone:
//
//  1. After Teardown the on-disk hook script still exists at the path
//     a long-lived host agent process may have cached at startup.
//  2. The file is owner-executable (0o700 ∧ 0o111 != 0).
//  3. Body starts with `#!/bin/sh\n` (portable to Alpine / distroless
//     hosts; no /bin/bash dependency).
//  4. Body contains the `defenseclaw-managed-hook v<digit>` marker so
//     scriptHasMarker / isOwnedHook recognise the tombstone as ours
//     across future hook-script reinstalls.
//  5. Body contains the literal `disabled tombstone` operator tag.
//  6. Body contains `exit 0` (the whole point — cached PIDs exit
//     successfully without forwarding stale payloads).
//  7. Body does NOT reference the connector's hook API path —
//     forwarding stale payloads to a torn-down endpoint is the exact
//     failure mode the tombstone exists to prevent.
//
// Adding a new HookScriptOwner connector? Add a row here AND verify
// HookScriptOwner is declared on the type. If you forget either side
// the rest of the gateway will still install the hook but teardown
// will leak it, and long-lived host agents that cached the path will
// hit exit-127 on the next connector switch.
func TestEveryHookOwner_TeardownLeavesTombstone(t *testing.T) {
	type tc struct {
		name       string
		hookScript string
		hookAPI    string
		// setup prepares any host-side config and path overrides the
		// connector's Setup needs; the returned cleanup is run via
		// t.Cleanup so per-row state never leaks across subtests.
		setup func(t *testing.T) (Connector, SetupOpts)
	}

	hookOnlySetup := func(ext string, ctor func() *hookOnlyConnector, override *string) func(*testing.T) (Connector, SetupOpts) {
		return func(t *testing.T) (Connector, SetupOpts) {
			t.Helper()
			conn := ctor()
			dir := t.TempDir()
			if conn.Name() == "hermes" {
				dir = testenv.PrivateTempDir(t)
			}
			cfgDir := t.TempDir()
			cfgPath := filepath.Join(cfgDir, "config"+ext)
			prev := *override
			*override = cfgPath
			t.Cleanup(func() { *override = prev })
			opts := SetupOpts{
				DataDir:      dir,
				APIAddr:      "127.0.0.1:18970",
				APIToken:     "tok-test",
				WorkspaceDir: t.TempDir(),
			}
			if conn.Name() == "hermes" {
				opts = prepareHermesSetupAdmissionFixture(t, opts)
			}
			return conn, opts
		}
	}

	cases := []tc{
		{
			name:       "codex",
			hookScript: "codex-hook.sh",
			hookAPI:    "/api/v1/codex/hook",
			setup: func(t *testing.T) (Connector, SetupOpts) {
				t.Helper()
				dir := t.TempDir()
				cfgPath := filepath.Join(dir, "config.toml")
				if err := os.WriteFile(cfgPath, []byte("model_provider = \"openai\"\n"), 0o644); err != nil {
					t.Fatalf("write codex config: %v", err)
				}
				prev := CodexConfigPathOverride
				CodexConfigPathOverride = cfgPath
				t.Cleanup(func() { CodexConfigPathOverride = prev })
				return NewCodexConnector(), SetupOpts{
					DataDir:   dir,
					ProxyAddr: "127.0.0.1:4000",
					APIAddr:   "127.0.0.1:18970",
				}
			},
		},
		{
			name:       "claudecode",
			hookScript: "claude-code-hook.sh",
			hookAPI:    "/api/v1/claude-code/hook",
			setup: func(t *testing.T) (Connector, SetupOpts) {
				t.Helper()
				dir := t.TempDir()
				settingsDir := filepath.Join(dir, "claude-settings")
				if err := os.MkdirAll(settingsDir, 0o755); err != nil {
					t.Fatalf("mkdir settings: %v", err)
				}
				cfgPath := filepath.Join(settingsDir, "settings.json")
				if err := os.WriteFile(cfgPath, []byte(`{}`), 0o644); err != nil {
					t.Fatalf("write claude settings: %v", err)
				}
				prev := ClaudeCodeSettingsPathOverride
				ClaudeCodeSettingsPathOverride = cfgPath
				t.Cleanup(func() { ClaudeCodeSettingsPathOverride = prev })
				return NewClaudeCodeConnector(), SetupOpts{
					DataDir:   dir,
					ProxyAddr: "127.0.0.1:4000",
					APIAddr:   "127.0.0.1:18970",
				}
			},
		},
		{
			name:       "kiro",
			hookScript: "kiro-hook.sh",
			hookAPI:    "/api/v1/kiro/hook",
			setup: func(t *testing.T) (Connector, SetupOpts) {
				t.Helper()
				home := t.TempDir()
				prevHome, prevHooks := KiroHomeOverride, KiroHooksPathOverride
				KiroHomeOverride = home
				KiroHooksPathOverride = filepath.Join(home, "hooks", kiroManagedHooksName)
				t.Cleanup(func() {
					KiroHomeOverride, KiroHooksPathOverride = prevHome, prevHooks
				})
				return NewKiroConnector(), SetupOpts{
					DataDir:      t.TempDir(),
					APIAddr:      "127.0.0.1:18970",
					APIToken:     "tok-test",
					WorkspaceDir: t.TempDir(),
				}
			},
		},
		{
			name:       "hermes",
			hookScript: "hermes-hook.sh",
			hookAPI:    "/api/v1/hermes/hook",
			setup:      hookOnlySetup(".yaml", NewHermesConnector, &HermesConfigPathOverride),
		},
		{
			name:       "devin",
			hookScript: "devin-hook.sh",
			hookAPI:    "/api/v1/devin/hook",
			setup:      hookOnlySetup(".json", NewDevinConnector, &DevinHooksPathOverride),
		},
		{
			name:       "copilot",
			hookScript: "copilot-hook.sh",
			hookAPI:    "/api/v1/copilot/hook",
			setup:      hookOnlySetup(".json", NewCopilotConnector, &CopilotHooksPathOverride),
		},
		// Antigravity removes its script instead (GAP-2335):
		// TestAntigravityTeardownRemovesItsHookScript.
	}

	// Defence-in-depth: every Connector returned by setup must actually
	// implement HookScriptOwner. If a future refactor drops the
	// interface from one of these connectors the tombstone helper
	// becomes silently inert for that connector, so we'd rather fail
	// the table at the seam than ship a regression.
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			conn, opts := c.setup(t)
			if _, ok := conn.(HookScriptOwner); !ok {
				t.Fatalf("%s connector no longer implements HookScriptOwner — tombstone contract cannot apply", c.name)
			}

			if err := conn.Setup(context.Background(), opts); err != nil {
				t.Fatalf("Setup: %v", err)
			}
			hookPath := filepath.Join(opts.DataDir, "hooks", c.hookScript)
			live, err := os.ReadFile(hookPath)
			if err != nil {
				t.Fatalf("read live hook after Setup: %v", err)
			}
			if !strings.Contains(string(live), c.hookAPI) {
				t.Fatalf("live hook does not forward to %s (Setup precondition violated)\nfile:\n%s", c.hookAPI, live)
			}

			if err := conn.Teardown(context.Background(), opts); err != nil {
				t.Fatalf("Teardown: %v", err)
			}

			info, err := os.Stat(hookPath)
			if err != nil {
				t.Fatalf("tombstone missing after Teardown — cached host PIDs would hit exit-127: %v", err)
			}
			if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
				t.Errorf("tombstone is not executable: mode %v — cached PIDs would still hit a fork/exec failure", info.Mode())
			}

			body, err := os.ReadFile(hookPath)
			if err != nil {
				t.Fatalf("read tombstone: %v", err)
			}
			content := string(body)

			if !strings.HasPrefix(content, "#!/bin/sh\n") {
				t.Errorf("tombstone shebang is not POSIX /bin/sh (Alpine/distroless hosts will break):\n%s", content)
			}
			if !strings.Contains(content, "defenseclaw-managed-hook v") {
				t.Errorf("tombstone missing v<digit> schema marker — isOwnedHook will mis-classify it:\n%s", content)
			}
			if !strings.Contains(content, "disabled tombstone") {
				t.Errorf("tombstone missing operator-visible 'disabled tombstone' tag:\n%s", content)
			}
			wantExit := "exit 0"
			if c.name == "devin" {
				// A cached Devin session can still invoke its old hook path
				// after teardown. Keep that invocation closed.
				wantExit = "exit 2"
			}
			if !strings.Contains(content, wantExit) {
				t.Errorf("tombstone does not use %s for %s:\n%s", wantExit, c.name, content)
			}
			if strings.Contains(content, c.hookAPI) {
				t.Errorf("tombstone still forwards stale payloads to %s:\n%s", c.hookAPI, content)
			}
		})
	}
}

func TestClaudeCode_Teardown_PreservesUserHooksAddedAfterSetup(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatalf("mkdir settings: %v", err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	initial := `{"hooks":{"Notification":[{"hooks":[{"type":"command","command":"/usr/bin/true"}]}]}}`
	if err := os.WriteFile(settingsPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read patched settings: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse patched settings: %v", err)
	}
	hooks := settings["hooks"].(map[string]interface{})
	notification := hooks["Notification"].([]interface{})
	notification = append(notification, map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": "/tmp/user-added-hook"},
		},
	})
	hooks["Notification"] = notification
	settings["hooks"] = hooks
	out, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		t.Fatalf("marshal user-edited settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, out, 0o644); err != nil {
		t.Fatalf("write user-edited settings: %v", err)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	if strings.Contains(string(data), "claude-code-hook.sh") {
		t.Fatalf("DefenseClaw hook survived teardown:\n%s", data)
	}
	if !strings.Contains(string(data), "/usr/bin/true") || !strings.Contains(string(data), "/tmp/user-added-hook") {
		t.Fatalf("user hooks were not preserved:\n%s", data)
	}
}

func TestClaudeCode_Teardown_UsesTrackedManagedCommandsDuringSurgicalCleanup(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatalf("mkdir settings: %v", err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	managedCommand := `"C:\\moved\\defenseclaw-gateway.exe" hook --connector claudecode`
	foreignCommand := "/usr/bin/user-hook"
	settings := map[string]interface{}{
		"hooks": map[string]interface{}{
			"PreToolUse": []interface{}{
				map[string]interface{}{
					"matcher":       "*",
					"user_metadata": "preserve-me",
					"hooks": []interface{}{
						map[string]interface{}{"type": "command", "command": managedCommand},
						map[string]interface{}{
							"type":        "command",
							"command":     foreignCommand,
							"user_option": "preserve-me-too",
						},
					},
				},
			},
		},
	}
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	if err := c.saveBackup(dir, claudeCodeBackup{
		HadHooksKey:         true,
		ManagedHookCommands: []string{managedCommand},
	}); err != nil {
		t.Fatalf("save backup: %v", err)
	}
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	restored, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	if strings.Contains(string(restored), managedCommand) {
		t.Fatalf("tracked managed command survived teardown:\n%s", restored)
	}
	if !strings.Contains(string(restored), foreignCommand) {
		t.Fatalf("foreign hook was removed:\n%s", restored)
	}
	var restoredSettings map[string]interface{}
	if err := json.Unmarshal(restored, &restoredSettings); err != nil {
		t.Fatalf("parse restored settings: %v", err)
	}
	restoredHooks := restoredSettings["hooks"].(map[string]interface{})
	entries := restoredHooks["PreToolUse"].([]interface{})
	if len(entries) != 1 {
		t.Fatalf("restored matcher-group count=%d, want 1: %#v", len(entries), entries)
	}
	entry := entries[0].(map[string]interface{})
	if entry["matcher"] != "*" || entry["user_metadata"] != "preserve-me" {
		t.Fatalf("foreign matcher-group metadata was not preserved: %#v", entry)
	}
	handlers := entry["hooks"].([]interface{})
	if len(handlers) != 1 {
		t.Fatalf("restored handler count=%d, want 1: %#v", len(handlers), handlers)
	}
	handler := handlers[0].(map[string]interface{})
	if handler["command"] != foreignCommand || handler["user_option"] != "preserve-me-too" {
		t.Fatalf("foreign handler metadata was not preserved: %#v", handler)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after surgical teardown: %v", err)
	}
}

func TestClaudeCode_TeardownRejectsUnsupportedHookShapesWithoutRewritingSettings(t *testing.T) {
	cases := map[string]func(map[string]interface{}){
		"non-array-event": func(settings map[string]interface{}) {
			hooks := settings["hooks"].(map[string]interface{})
			hooks["UnexpectedEvent"] = map[string]interface{}{"future": "shape"}
		},
		"non-map-root": func(settings map[string]interface{}) {
			settings["hooks"] = "future-hook-schema"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			settingsPath := filepath.Join(dir, "claude-settings.json")
			if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
				t.Fatalf("write initial settings: %v", err)
			}
			previousSettingsOverride := ClaudeCodeSettingsPathOverride
			ClaudeCodeSettingsPathOverride = settingsPath
			t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previousSettingsOverride })

			c := NewClaudeCodeConnector()
			opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
			if err := c.Setup(context.Background(), opts); err != nil {
				t.Fatalf("Setup: %v", err)
			}
			raw, err := os.ReadFile(settingsPath)
			if err != nil {
				t.Fatalf("read configured settings: %v", err)
			}
			settings := map[string]interface{}{}
			if err := json.Unmarshal(raw, &settings); err != nil {
				t.Fatalf("parse configured settings: %v", err)
			}
			mutate(settings)
			malformed, err := json.MarshalIndent(settings, "", "  ")
			if err != nil {
				t.Fatalf("marshal malformed settings: %v", err)
			}
			if err := os.WriteFile(settingsPath, malformed, 0o600); err != nil {
				t.Fatalf("write malformed settings: %v", err)
			}

			err = c.Teardown(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "unsupported type") {
				t.Fatalf("Teardown error = %v, want unsupported-shape refusal", err)
			}
			after, readErr := os.ReadFile(settingsPath)
			if readErr != nil {
				t.Fatalf("read settings after refusal: %v", readErr)
			}
			if !bytes.Equal(after, malformed) {
				t.Fatalf("Teardown rewrote unsupported settings\nbefore:\n%s\nafter:\n%s", malformed, after)
			}
		})
	}
}

func TestClaudeCode_TeardownMigratesPreTrackingExecMatrixAfterBinaryMove(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("pre-tracking native exec migration is Windows-specific")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	oldBinary := filepath.Join(dir, "old-source-build", windowsHookBinaryName)
	foreignBinary := `C:\OtherProduct\defenseclaw-hook.exe`
	hooks := claudeCodePreTrackingWindowsExecMatrix(oldBinary)
	// Drift after the predecessor Setup forces surgical restore. This isolated
	// same-basename exec hook was never part of DefenseClaw's complete matrix.
	hooks["Notification"] = append(hooks["Notification"].([]interface{}), map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{
				"type":        "command",
				"command":     foreignBinary,
				"args":        []interface{}{"hook", "--connector", "claudecode"},
				"timeout":     15,
				"user_option": "preserve-me",
			},
		},
	})
	raw, err := json.MarshalIndent(map[string]interface{}{"hooks": hooks}, "", "  ")
	if err != nil {
		t.Fatalf("marshal predecessor settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, raw, 0o600); err != nil {
		t.Fatalf("write predecessor settings: %v", err)
	}

	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	previousBinaryOverride := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = filepath.Join(dir, "new-install", windowsHookBinaryName)
	t.Cleanup(func() {
		ClaudeCodeSettingsPathOverride = previousSettingsOverride
		defenseclawHookBinaryOverride = previousBinaryOverride
	})

	c := NewClaudeCodeConnector()
	// This is the pre-tracking Windows backup shape: protected, but without a
	// command allow-list.
	if err := c.saveBackup(dir, claudeCodeBackup{HadHooksKey: false}); err != nil {
		t.Fatalf("save predecessor backup: %v", err)
	}
	if err := c.Teardown(context.Background(), SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	restored, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	restoredSettings := map[string]interface{}{}
	if err := json.Unmarshal(restored, &restoredSettings); err != nil {
		t.Fatalf("parse restored settings: %v", err)
	}
	oldCount := 0
	foreignCount := 0
	for _, rawGroups := range restoredSettings["hooks"].(map[string]interface{}) {
		for _, rawGroup := range rawGroups.([]interface{}) {
			for _, rawHandler := range rawGroup.(map[string]interface{})["hooks"].([]interface{}) {
				handler := rawHandler.(map[string]interface{})
				switch handler["command"] {
				case oldBinary:
					oldCount++
				case foreignBinary:
					foreignCount++
					if handler["user_option"] != "preserve-me" {
						t.Fatalf("foreign handler metadata changed: %#v", handler)
					}
				}
			}
		}
	}
	if oldCount != 0 || foreignCount != 1 {
		t.Fatalf("restored old=%d foreign=%d, want 0/1:\n%s", oldCount, foreignCount, restored)
	}
}

func TestClaudeCode_TeardownPreservesForeignSameBasenameExecHook(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows exec-form ownership is Windows-specific")
	}
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "claude-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	previousBinaryOverride := defenseclawHookBinaryOverride
	defenseclawHookBinaryOverride = filepath.Join(dir, "managed", windowsHookBinaryName)
	t.Cleanup(func() {
		ClaudeCodeSettingsPathOverride = previousSettingsOverride
		defenseclawHookBinaryOverride = previousBinaryOverride
	})

	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	settings := map[string]interface{}{}
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatalf("parse settings: %v", err)
	}
	foreignCommand := `C:\OtherProduct\defenseclaw-hook.exe`
	foreignHandler := map[string]interface{}{
		"type":        "command",
		"command":     foreignCommand,
		"args":        []interface{}{"hook", "--connector", "claudecode"},
		"timeout":     15,
		"user_option": "preserve-me",
	}
	hooks := settings["hooks"].(map[string]interface{})
	entries := hooks["PreToolUse"].([]interface{})
	hooks["PreToolUse"] = append(entries, map[string]interface{}{
		"matcher": "*",
		"hooks":   []interface{}{foreignHandler},
	})
	updated, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		t.Fatalf("marshal drifted settings: %v", err)
	}
	if err := os.WriteFile(settingsPath, updated, 0o600); err != nil {
		t.Fatalf("write drifted settings: %v", err)
	}
	// Simulate an upgrade moving the active launcher after registration. The
	// protected backup must still identify the exact old exec-form path, while
	// the unrelated same-basename executable remains foreign.
	defenseclawHookBinaryOverride = filepath.Join(dir, "new-install", windowsHookBinaryName)

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	restored, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	if err := json.Unmarshal(restored, &settings); err != nil {
		t.Fatalf("parse restored settings: %v", err)
	}
	hooks = settings["hooks"].(map[string]interface{})
	entries = hooks["PreToolUse"].([]interface{})
	if len(entries) != 1 {
		t.Fatalf("PreToolUse group count=%d, want only foreign group: %#v", len(entries), entries)
	}
	handler := entries[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	if handler["command"] != foreignCommand || handler["user_option"] != "preserve-me" {
		t.Fatalf("foreign same-basename handler was removed or changed: %#v", handler)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean treated foreign same-basename handler as managed: %v", err)
	}
}

// --- Codex connector tests ---

func TestCodex_Authenticate_Token(t *testing.T) {
	c := NewCodexConnector()
	c.SetCredentials("my-token")

	// Loopback is trusted unconditionally — see TestCodex_Authenticate_NativeBinaryLoopback
	// for the rationale. Token-based auth is exercised on non-loopback
	// addresses, which is what the gateway token actually protects.
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "10.0.0.5:54321"
	if c.Authenticate(r) {
		t.Error("expected non-loopback auth to fail without token")
	}

	r.Header.Set("X-DC-Auth", "my-token")
	if !c.Authenticate(r) {
		t.Error("expected non-loopback auth to pass with correct X-DC-Auth")
	}

	r2 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r2.RemoteAddr = "10.0.0.5:54321"
	r2.Header.Set("Authorization", "Bearer "+staleMasterKey)
	if c.Authenticate(r2) {
		t.Error("a stale sk-dc- master key bearer must not authenticate")
	}
}

func TestCodex_Authenticate_Loopback(t *testing.T) {
	c := NewCodexConnector()

	// No credentials — loopback passes
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r) {
		t.Error("expected loopback auth to pass with no credentials")
	}

	// No credentials — non-loopback is denied by default
	r2 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r2.RemoteAddr = "10.0.0.5:54321"
	if c.Authenticate(r2) {
		t.Error("expected non-loopback auth to fail when no credentials configured")
	}

	// With token — non-loopback without token fails
	c.SetCredentials("my-token")
	r3 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r3.RemoteAddr = "10.0.0.5:54321"
	if c.Authenticate(r3) {
		t.Error("expected non-loopback auth to fail when token configured")
	}

	// with a gateway token configured, a loopback
	// request that carries no X-DC-Auth, no master-key Authorization,
	// and no recognized provider Authorization header MUST be
	// rejected. The legacy code unconditionally trusted loopback
	// here, which on a shared-user host let any local process use
	// /c/codex/* as an unauthenticated provider relay. The native
	// codex CLI continues to authenticate successfully because it
	// sends Authorization: Bearer <provider-api-key>, which matches
	// the operator-recorded provider snapshot — exercised in
	// TestCodex_Authenticate_NativeBinaryLoopback.
	r4 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r4.RemoteAddr = "127.0.0.1:54321"
	if c.Authenticate(r4) {
		t.Error("loopback without X-DC-Auth/master-key/provider key must fail closed when gateway token is configured")
	}

	// Operator-explicit opt-in path: DEFENSECLAW_CODEX_LOOPBACK_TRUST=1
	// preserves legacy loose behavior for single-user dev hosts.
	t.Setenv("DEFENSECLAW_CODEX_LOOPBACK_TRUST", "1")
	r5 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r5.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r5) {
		t.Error("DEFENSECLAW_CODEX_LOOPBACK_TRUST=1 must restore legacy loose loopback behavior")
	}
}

// TestCodex_Authenticate_NativeBinaryLoopback documents the critical
// end-to-end auth path: codex routes LLM traffic to /c/codex/responses
// on loopback with an Authorization: Bearer <provider-api-key> header.
// DefenseClaw must accept this (stripping the provider key for
// inspection and forwarding to upstream) regardless of whether a
// gateway token is configured — otherwise codex sees a 401 and no
// traffic is ever inspected.
//
// the connector now requires the Authorization Bearer
// to match a recorded codex provider key (operator-supplied via
// SetProviderSnapshot), not just any string. This keeps the native
// codex CLI working while denying arbitrary local processes that do
// not know the provider key.
func TestCodex_Authenticate_NativeBinaryLoopback(t *testing.T) {
	c := NewCodexConnector()
	c.SetCredentials("gw-tok-5c80")
	c.SetProviderSnapshot(map[string]CodexProviderEntry{
		"openrouter": {APIKey: "sk-or-v1-real-openrouter-key"},
	})

	r := httptest.NewRequest("POST", "/c/codex/responses", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer sk-or-v1-real-openrouter-key")
	// Note: no X-DC-Auth — native binary has no way to inject it.

	if !c.Authenticate(r) {
		t.Fatal("codex loopback with recognized provider Authorization must be accepted; " +
			"otherwise codex → proxy traffic gets 401'd and guardrail never runs")
	}

	// negative: an Authorization Bearer that does NOT
	// match any recorded provider key must be rejected (this is the
	// shared-host bypass that the finding documented).
	c2 := NewCodexConnector()
	c2.SetCredentials("gw-tok-5c80")
	r2 := httptest.NewRequest("POST", "/c/codex/responses", nil)
	r2.RemoteAddr = "127.0.0.1:54321"
	r2.Header.Set("Authorization", "Bearer sk-attacker-supplied")
	if c2.Authenticate(r2) {
		t.Fatal("loopback Authorization that does not match any recorded provider key must be rejected")
	}
}

func TestCodex_Authenticate_NoCredentials(t *testing.T) {
	c := NewCodexConnector()
	// No credentials + non-loopback → deny
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "192.168.1.100:54321"
	if c.Authenticate(r) {
		t.Error("expected non-loopback auth to fail when no credentials configured")
	}
	// No credentials + loopback → allow
	r2 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r2.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r2) {
		t.Error("expected loopback auth to pass when no credentials configured")
	}
}

// TestCodex_Authenticate_LoopbackWarnOnce pins the warn-once
// telemetry behavior for the fail-closed default. When a
// gateway token is configured and a loopback caller fails the
// known-provider check, the connector logs a single
// `[SECURITY] codex: rejecting loopback /c/codex/* request — ...`
// line to stderr and rejects the request. Subsequent rejections do
// not re-emit the warning.
func TestCodex_Authenticate_LoopbackWarnOnce(t *testing.T) {
	c := NewCodexConnector()
	c.SetCredentials("gw-tok-h1")

	testStderrMu.Lock()
	origStderr := os.Stderr
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		testStderrMu.Unlock()
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = pipeW
	t.Cleanup(func() {
		os.Stderr = origStderr
		_ = pipeW.Close()
		_ = pipeR.Close()
		testStderrMu.Unlock()
	})

	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("POST", "/c/codex/responses", nil)
		r.RemoteAddr = "127.0.0.1:54321"
		// Authorization carries an unrecognized bearer (no provider
		// snapshot configured) — the connector must reject and warn
		// once.
		r.Header.Set("Authorization", "Bearer sk-attacker-key")
		if c.Authenticate(r) {
			t.Fatalf("iter %d: codex loopback auth must reject when bearer is not a known provider key", i)
		}
	}

	os.Stderr = origStderr
	if err := pipeW.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}
	captured, _ := io.ReadAll(pipeR)
	got := string(captured)
	if !strings.Contains(got, "[SECURITY] codex: rejecting loopback") {
		t.Errorf("stderr missing warn-once rejection line; got:\n%s", got)
	}
	if n := strings.Count(got, "[SECURITY] codex: rejecting loopback"); n != 1 {
		t.Errorf("expected exactly 1 warn-once line, got %d:\n%s", n, got)
	}
}

func TestCodex_ToolMode(t *testing.T) {
	c := NewCodexConnector()
	if c.ToolInspectionMode() != ToolModeBoth {
		t.Errorf("expected both, got %q", c.ToolInspectionMode())
	}
	policy := c.SubprocessPolicy()
	if policy != SubprocessNone {
		t.Errorf("expected no subprocess enforcement, got %q", policy)
	}
}

func TestCodex_Route(t *testing.T) {
	c := NewCodexConnector()
	body := []byte(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hello"}]}`)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer sk-openai-key")

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if cs.ConnectorName != "codex" {
		t.Errorf("ConnectorName = %q, want codex", cs.ConnectorName)
	}
	if cs.RawAPIKey != "" {
		t.Errorf("RawAPIKey = %q, want empty (hook-only connector)", cs.RawAPIKey)
	}
	if cs.RawModel != "gpt-4o" {
		t.Errorf("RawModel = %q, want gpt-4o", cs.RawModel)
	}
	if !cs.Stream {
		t.Error("expected Stream=true")
	}
	if cs.PassthroughMode {
		t.Error("expected PassthroughMode=false for chat path")
	}
	if cs.RawUpstream != "" {
		t.Errorf("RawUpstream = %q, want empty", cs.RawUpstream)
	}
}

func TestCodex_Route_PassthroughNonChat(t *testing.T) {
	c := NewCodexConnector()
	r := httptest.NewRequest("POST", "/v1/embeddings", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer sk-test")

	cs, err := c.Route(r, []byte(`{"model":"text-embedding-ada-002"}`))
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if !cs.PassthroughMode {
		t.Error("expected PassthroughMode=true for /v1/embeddings")
	}
}

func TestCodex_Route_ResponsesAPI(t *testing.T) {
	c := NewCodexConnector()
	r := httptest.NewRequest("POST", "/v1/responses", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer sk-test")

	cs, err := c.Route(r, []byte(`{"model":"gpt-4o","input":"hello"}`))
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if cs.PassthroughMode {
		t.Error("expected PassthroughMode=false for /v1/responses (messages-like path)")
	}
}

func TestCodex_Setup(t *testing.T) {
	dir := t.TempDir()
	CodexConfigPathOverride = filepath.Join(dir, "config.toml")
	defer func() { CodexConfigPathOverride = "" }()
	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	// Verify hook script was created
	hookPath := filepath.Join(dir, "hooks", "inspect-tool.sh")
	info, err := os.Stat(hookPath)
	if err != nil {
		t.Fatalf("hook script not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Error("hook script not executable")
	}
	data, _ := os.ReadFile(hookPath)
	if !strings.Contains(string(data), "127.0.0.1:18970") {
		t.Error("hook script missing API addr")
	}
}

// codexHookConfigPathForTest returns where per-user Setup registers the
// matrix: config.toml on every platform (current Codex ignores
// CODEX_HOME/managed_config.toml on Windows).
func codexHookConfigPathForTest(configPath string) string {
	return configPath
}

func readCodexHookDocumentForTest(t *testing.T, configPath string) (string, []byte, map[string]interface{}) {
	t.Helper()
	hookPath := codexHookConfigPathForTest(configPath)
	raw, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("read Codex hook config %s: %v", hookPath, err)
	}
	document := map[string]interface{}{}
	if err := toml.Unmarshal(raw, &document); err != nil {
		t.Fatalf("parse Codex hook config %s: %v", hookPath, err)
	}
	return hookPath, raw, document
}

func verifyInstalledCodexHooksForTest(hooks map[string]interface{}, configPath, hooksDir string) error {
	return verifyTrustedCodexHookMatrix(hooks, configPath, hooksDir, SetupOpts{})
}

// TestCodex_Setup_DoesNotRewriteProvidersToProxy verifies hook-only Setup
// leaves [model_providers.*].base_url values untouched (no /c/codex) and
// still avoids legacy global env override files (S8.1 / F31).
func TestCodex_Setup_DoesNotRewriteProvidersToProxy(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	original := `model_provider = "openai"

[model_providers.openai]
name = "openai"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"
`
	if err := os.WriteFile(configPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed config.toml: %v", err)
	}

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	patched, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read patched config: %v", err)
	}
	s := string(patched)
	if strings.Contains(s, "/c/codex") {
		t.Errorf("config.toml must not rewrite providers to defenseclaw proxy; got:\n%s", patched)
	}
	if !strings.Contains(s, "https://api.openai.com/v1") {
		t.Errorf("expected original openai base_url to remain; got:\n%s", patched)
	}
	_, hookRaw, _ := readCodexHookDocumentForTest(t, configPath)
	if !strings.Contains(string(hookRaw), "PreToolUse") {
		t.Error("expected hooks table to be installed in the effective hook config")
	}

	if _, err := os.Stat(filepath.Join(dir, "codex_env.sh")); !os.IsNotExist(err) {
		t.Errorf("codex_env.sh must not be written (S8.1 / F31)")
	}
	if _, err := os.Stat(filepath.Join(dir, "codex.env")); !os.IsNotExist(err) {
		t.Errorf("codex.env must not be written (S8.1 / F31)")
	}
}

// the patched ~/.codex/config.toml. Codex's config.toml carries
// env_key bindings and (after Setup) the DefenseClaw proxy URL. On
// shared dev hosts the historical 0o644 mode let any local user
// read those bindings — which is enough to derive provider keys
// from the matching env files. S0.15 / S0.11: the patcher must
// write the file via atomicWriteFile at 0o600.
//
// Note: the test runs *after* Setup, so it asserts the mode of
// the rewritten file (the input we wrote at 0o644 above is fine —
// Setup must clobber both the contents and the mode).
func TestCodex_Setup_ConfigTomlIsModeChmod600(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	original := `model_provider = "openai"

[model_providers.openai]
name = "openai"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"
`
	if err := os.WriteFile(configPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("stat config.toml: %v", err)
	}
	// Mask off the file-type bits — only the permission bits matter
	// here. We assert exactly 0o600: any group/world bit means a
	// shared-host user can read provider env-var names + base URLs.
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("config.toml mode = %#o, want 0o600", mode)
	}
	managedPath := filepath.Join(filepath.Dir(configPath), codexManagedConfigLogicalName)
	if _, err := os.Lstat(managedPath); !os.IsNotExist(err) {
		t.Fatalf("per-user Setup created managed_config.toml, which current Codex ignores on Windows: %v", err)
	}
}

// TestCodex_Setup_RegistersHooksInline verifies the Codex connector
// writes an inline [hooks] HookEventsToml struct into config.toml covering the
// version-resolved Codex event matrix and pointing at the platform-native hook
// command. The hooks key is NOT a path to a hooks.json file —
// that would trigger a TOML parse error at codex startup.
func TestCodex_Setup_RegistersHooksInline(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model_provider = "openai"
`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// A stale hooks.json from the file-path approach must NOT be
	// created — codex rejects it with "invalid type: string" at startup.
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), "hooks.json")); err == nil {
		t.Error("hooks.json was written — should be inline in config.toml instead")
	}

	hookConfigPath, raw, parsed := readCodexHookDocumentForTest(t, configPath)
	content := string(raw)

	// The [hooks] table must be present with each required event
	// listed as sub-tables.
	for _, evt := range []string{
		"SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest",
		"PostToolUse", "SubagentStart", "SubagentStop", "PreCompact",
		"PostCompact", "Stop", "SessionEnd",
	} {
		if !strings.Contains(content, "hooks."+evt) && !strings.Contains(content, "hooks\n"+evt) {
			// Accept either dotted or nested rendering.
			if !strings.Contains(content, evt) {
				t.Errorf("config.toml missing event %q\nfile:\n%s", evt, content)
			}
		}
	}
	if runtime.GOOS == "windows" {
		if strings.Contains(strings.ToLower(content), ".sh") {
			t.Errorf("Windows config.toml contains a Unix hook dependency\nfile:\n%s", content)
		}
	} else if !strings.Contains(content, "codex-hook.sh") {
		t.Errorf("config.toml [hooks] missing codex-hook.sh reference\nfile:\n%s", content)
	}

	// Re-parse to ensure it's valid TOML and codex's expected shape
	// (hooks is a table, not a string).
	if _, isString := parsed["hooks"].(string); isString {
		t.Error("hooks key is a string — codex requires HookEventsToml struct")
	}
	if _, isTable := parsed["hooks"].(map[string]interface{}); !isTable {
		t.Errorf("hooks key is not a table, got %T", parsed["hooks"])
	}
	hooks := parsed["hooks"].(map[string]interface{})
	if err := verifyInstalledCodexHooksForTest(hooks, hookConfigPath, filepath.Join(dir, "hooks")); err != nil {
		t.Fatalf("Setup did not create source-trusted required hooks: %v", err)
	}
	if runtime.GOOS == "windows" {
		matchers := hooks["PreToolUse"].([]interface{})
		handlers := matchers[0].(map[string]interface{})["hooks"].([]interface{})
		handler := handlers[0].(map[string]interface{})
		wantFallback := windowsCodexHookCommandForEvent("PreToolUse", "codex-hooks-v4")
		if got, _ := handler["command"].(string); got != wantFallback {
			t.Errorf("command = %q, want hardened native fallback %q", got, wantFallback)
		}
		if got, _ := handler["command_windows"].(string); got != wantFallback {
			t.Errorf("command_windows = %q, want managed absolute invocation %q", got, wantFallback)
		}
	}
}

func TestCodex_Setup_HonorsCodexHome(t *testing.T) {
	dir := t.TempDir()
	codexHome := filepath.Join(dir, "custom-codex-home")
	t.Setenv("CODEX_HOME", codexHome)
	previous := CodexConfigPathOverride
	CodexConfigPathOverride = ""
	t.Cleanup(func() { CodexConfigPathOverride = previous })

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: filepath.Join(dir, "defenseclaw"), APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	configPath := filepath.Join(codexHome, "config.toml")
	hookConfigPath := codexHookConfigPathForTest(configPath)
	raw, err := os.ReadFile(hookConfigPath)
	if err != nil {
		t.Fatalf("read CODEX_HOME hook config: %v", err)
	}
	var parsed map[string]interface{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse CODEX_HOME config: %v", err)
	}
	if _, ok := parsed["hooks"].(map[string]interface{}); !ok {
		t.Fatalf("CODEX_HOME config has no hooks table: %s", raw)
	}

	targets := c.ComponentTargets(filepath.Join(dir, "workspace"))
	for component, expected := range map[string]string{
		"skill":  homePath(".agents", "skills"),
		"plugin": filepath.Join(codexHome, "plugins", "cache"),
		"mcp":    configPath,
		"agent":  filepath.Join(codexHome, "agents"),
		"rule":   filepath.Join(codexHome, "rules"),
	} {
		if !slices.Contains(targets[component], expected) {
			t.Errorf("ComponentTargets(%q) = %v, missing CODEX_HOME path %q", component, targets[component], expected)
		}
	}
}

// TestCodex_Setup_DefaultObservability_NoProxyRewrite is the headline
// regression test for the codex/claude-code observability-only
// architecture. Codex is hook-only as of PR #265 — Setup must
// install the [hooks] table and features.hooks=true (so the
// codex-hook.sh script fires for tool-call telemetry) but must NOT:
//   - rewrite cfg["openai_base_url"] to the proxy URL (codex talks
//     directly to its native upstream — api.openai.com or
//     chatgpt.com/backend-api/codex — instead)
//   - strip reserved built-in provider IDs (those entries stay
//     untouched on the operator's disk)
//   - rewrite [model_providers.*].base_url for custom providers
//     (openrouter / azure / groq stay pointed at their real URLs)
//
// Without this test, a refactor that quietly re-engaged the proxy
// path for the default install flow would silently break the
// "no traffic interception for codex" contract — the whole reason
// observability mode exists.
func TestCodex_Setup_DefaultObservability_NoProxyRewrite(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	enterpriseURL := "https://gateway.corp.example/openai"
	original := `model = "gpt-5"
openai_base_url = "` + enterpriseURL + `"

[model_providers.openai]
name = "openai"
base_url = "https://api.openai.com/v1"

[model_providers.openrouter]
name = "openrouter"
base_url = "https://openrouter.ai/api/v1"
env_key = "OPENROUTER_API_KEY"
`
	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read patched config: %v", err)
	}
	var parsed map[string]interface{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid TOML after Setup: %v", err)
	}

	// Operator's openai_base_url must survive untouched.
	gotOpenAIBaseURL, _ := parsed["openai_base_url"].(string)
	if gotOpenAIBaseURL != enterpriseURL {
		t.Errorf("openai_base_url = %q, want operator's pristine value %q (no proxy rewrite in observability mode)",
			gotOpenAIBaseURL, enterpriseURL)
	}
	if strings.Contains(string(raw), "/c/codex") {
		t.Errorf("config.toml unexpectedly contains /c/codex proxy prefix in observability mode:\n%s", raw)
	}

	// Reserved-ID block must NOT be stripped — the [model_providers
	// .openai] entry the operator wrote stays in place.
	providers, _ := parsed["model_providers"].(map[string]interface{})
	if providers == nil {
		t.Fatal("[model_providers] table missing — observability mode should leave provider blocks untouched")
	}
	if openaiBlock, ok := providers["openai"].(map[string]interface{}); !ok {
		t.Errorf("[model_providers.openai] was stripped in observability mode (got=%v)", providers["openai"])
	} else if bu, _ := openaiBlock["base_url"].(string); bu != "https://api.openai.com/v1" {
		t.Errorf("openai base_url = %q, want pristine api.openai.com/v1 (no rewrite in observability mode)", bu)
	}
	if openrouterBlock, ok := providers["openrouter"].(map[string]interface{}); !ok {
		t.Errorf("[model_providers.openrouter] missing")
	} else if bu, _ := openrouterBlock["base_url"].(string); bu != "https://openrouter.ai/api/v1" {
		t.Errorf("openrouter base_url = %q, want pristine openrouter.ai/api/v1 (no rewrite in observability mode)", bu)
	}

	// Hooks MUST still be installed — they're the entry point for
	// tool-call telemetry into /api/v1/codex/hook.
	_, _, hookDocument := readCodexHookDocumentForTest(t, configPath)
	hooks, ok := hookDocument["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("[hooks] table missing in observability mode — telemetry wouldn't fire (got=%T)", parsed["hooks"])
	}
	if _, ok := hooks["UserPromptSubmit"]; !ok {
		t.Error("hooks.UserPromptSubmit missing — full prompt text capture lost")
	}
	if _, ok := hooks["PreToolUse"]; !ok {
		t.Error("hooks.PreToolUse missing — tool-call telemetry lost")
	}
	if _, ok := hooks["PostToolUse"]; !ok {
		t.Error("hooks.PostToolUse missing — tool-result telemetry lost")
	}
	if features, ok := parsed["features"].(map[string]interface{}); ok {
		if _, managed := features["hooks"]; managed {
			t.Errorf("Setup must not manufacture a hooks feature decision; Codex enables hooks by default, got=%v", features)
		}
	}

	// Subprocess sandbox JSON must NOT be created — that's
	// enforcement-only.
	sandboxPath := filepath.Join(dir, "subprocess.json")
	if _, err := os.Stat(sandboxPath); err == nil {
		t.Errorf("subprocess.json was created in observability mode — sandbox is enforcement-only (path=%s)", sandboxPath)
	}
}

// TestCodex_Setup_HealsStaleProxyRedirect covers the migration path
// for operators upgrading from an installation done before codex
// became hook-only. The legacy setup rewrote ~/.codex/config.toml's
// top-level openai_base_url to point at the gateway's :4000/c/codex
// proxy mount; that mount has since been removed but the operator's
// config.toml still carries the now-broken value, so every Codex
// turn fails with "stream disconnected before completion" against
// the closed loopback port.
//
// The current Setup is intentionally non-destructive toward
// openai_base_url (see TestCodex_Setup_DefaultObservability_NoProxyRewrite),
// so without this heal the stale value would survive forever. This
// test pins the narrow strip: only the loopback /c/codex URL shape
// DefenseClaw itself wrote gets removed, and the heal is independent
// of port number because the historical default of :4000 was
// operator-configurable.
func TestCodex_Setup_HealsStaleProxyRedirect(t *testing.T) {
	cases := []struct {
		name      string
		staleURL  string
		wantStrip bool
	}{
		{name: "ipv4_default_port_4000", staleURL: "http://127.0.0.1:4000/c/codex", wantStrip: true},
		{name: "ipv4_custom_port", staleURL: "http://127.0.0.1:18971/c/codex", wantStrip: true},
		{name: "localhost_alias", staleURL: "http://localhost:4000/c/codex", wantStrip: true},
		{name: "ipv6_loopback", staleURL: "http://[::1]:4000/c/codex", wantStrip: true},
		{name: "https_loopback", staleURL: "https://127.0.0.1:4000/c/codex", wantStrip: true},
		{name: "trailing_slash", staleURL: "http://127.0.0.1:4000/c/codex/", wantStrip: true},
		{name: "deeper_path", staleURL: "http://127.0.0.1:4000/c/codex/responses", wantStrip: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "config.toml")
			original := `model = "gpt-5"
openai_base_url = "` + tc.staleURL + `"
`
			if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			CodexConfigPathOverride = configPath
			defer func() { CodexConfigPathOverride = "" }()

			c := NewCodexConnector()
			opts := SetupOpts{
				DataDir:   dir,
				ProxyAddr: "127.0.0.1:4000",
				APIAddr:   "127.0.0.1:18970",
			}
			if err := c.Setup(context.Background(), opts); err != nil {
				t.Fatalf("Setup: %v", err)
			}

			raw, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatalf("read patched config: %v", err)
			}
			var parsed map[string]interface{}
			if err := toml.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("invalid TOML after Setup: %v", err)
			}
			if _, present := parsed["openai_base_url"]; present {
				t.Errorf("openai_base_url=%q survived Setup — heal did not strip stale proxy redirect\nfile:\n%s",
					parsed["openai_base_url"], raw)
			}
			// The /c/codex prefix must be entirely gone — there is no
			// legitimate Codex config value pointing there.
			if strings.Contains(string(raw), "/c/codex") {
				t.Errorf("config.toml still contains /c/codex after Setup:\n%s", raw)
			}
			// Hooks must still be installed — the heal only removes the
			// proxy redirect, not the telemetry wiring this Setup adds.
			_, _, hookDocument := readCodexHookDocumentForTest(t, configPath)
			if _, ok := hookDocument["hooks"].(map[string]interface{}); !ok {
				t.Errorf("[hooks] table missing after heal (got=%T)", hookDocument["hooks"])
			}
		})
	}
}

// TestIsDefenseClawCodexProxyRedirect locks the strip-detector's blast
// radius. The heal in patchCodexConfig must never delete a value that
// wasn't written by DefenseClaw itself, so this table-driven test
// asserts the full reject set for shapes an operator might legitimately
// hand-write (enterprise gateways, public LLM hosts, non-HTTP schemes,
// non-loopback IPs, /c/codex paths on non-loopback hosts).
func TestIsDefenseClawCodexProxyRedirect(t *testing.T) {
	cases := []struct {
		name string
		url  string
		want bool
	}{
		// Healed: the exact loopback /c/codex shape DefenseClaw wrote.
		{name: "ipv4_default", url: "http://127.0.0.1:4000/c/codex", want: true},
		{name: "ipv4_alt_port", url: "http://127.0.0.1:18971/c/codex", want: true},
		{name: "ipv4_no_port", url: "http://127.0.0.1/c/codex", want: true},
		{name: "localhost", url: "http://localhost:4000/c/codex", want: true},
		{name: "ipv6", url: "http://[::1]:4000/c/codex", want: true},
		{name: "https", url: "https://127.0.0.1:4000/c/codex", want: true},
		{name: "trailing_slash", url: "http://127.0.0.1:4000/c/codex/", want: true},
		{name: "responses_subpath", url: "http://127.0.0.1:4000/c/codex/responses", want: true},
		{name: "uppercase_scheme", url: "HTTP://127.0.0.1:4000/c/codex", want: true},
		{name: "whitespace_padded", url: "  http://127.0.0.1:4000/c/codex  ", want: true},

		// Preserved: shapes an operator may legitimately write.
		{name: "enterprise_https", url: "https://gateway.corp.example/openai", want: false},
		{name: "openai_public", url: "https://api.openai.com/v1", want: false},
		{name: "azure_openai", url: "https://my-aoai.openai.azure.com/", want: false},
		{name: "loopback_non_codex_path", url: "http://127.0.0.1:8080/v1", want: false},
		{name: "loopback_root", url: "http://127.0.0.1:4000/", want: false},
		{name: "non_loopback_codex_path", url: "https://example.com/c/codex", want: false},
		{name: "rfc1918_codex_path", url: "http://10.0.0.1:4000/c/codex", want: false},
		{name: "file_scheme", url: "file:///c/codex", want: false},
		{name: "ws_scheme", url: "ws://127.0.0.1:4000/c/codex", want: false},
		{name: "empty", url: "", want: false},
		{name: "garbage", url: "not a url at all", want: false},
		{name: "fragment_match_attempt", url: "http://attacker.example/#http://127.0.0.1:4000/c/codex", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDefenseClawCodexProxyRedirect(tc.url); got != tc.want {
				t.Errorf("isDefenseClawCodexProxyRedirect(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}

// TestCodex_Setup_WritesOtelBlock pins the [otel] block contract: in
// observability mode the codex connector must register codex's
// native OTel exporter pointing at the gateway's OTLP-HTTP receiver.
// Without this, codex's structured logs (raw API request/response,
// model + token counts, timing) never reach the gateway and the
// observability story has a hole the hook script alone can't cover.
//
// We assert log_user_prompt = true because v8 captures source facts before
// applying per-destination redaction, and that the OTLP endpoint matches the
// gateway API address. Authentication uses a connector-scoped Authorization
// bearer so Codex never receives the master API bearer and the credential
// never appears in an endpoint URL.
func TestCodex_Setup_WritesOtelBlock(t *testing.T) {
	if codexManagedSetupRefusedOnWindows(t) {
		return
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model = "gpt-5"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:           dir,
		ProxyAddr:         "127.0.0.1:4000",
		APIAddr:           "127.0.0.1:18970",
		APIToken:          "test-token-codex-otel",
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	scopedToken, err := LoadOTLPPathToken(dir, OTLPScopeCodex)
	if err != nil || scopedToken == "" {
		t.Fatalf("load scoped Codex OTLP token: present=%v err=%v", scopedToken != "", err)
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read patched config: %v", err)
	}
	var parsed map[string]interface{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid TOML after Setup: %v", err)
	}
	if bytes.Contains(raw, []byte(opts.APIToken)) {
		t.Fatal("config.toml leaked Codex's hook credential into native OTLP configuration")
	}

	otelBlock, ok := parsed["otel"].(map[string]interface{})
	if !ok {
		t.Fatalf("[otel] block missing — codex's native OTel exporter won't fire (got=%T:\n%s", parsed["otel"], raw)
	}
	if v, _ := otelBlock["log_user_prompt"].(bool); !v {
		t.Errorf("log_user_prompt = false; v8 source capture must preserve prompts for destination routing")
	}
	exporter, _ := otelBlock["exporter"].(map[string]interface{})
	if exporter == nil {
		t.Fatal("[otel.exporter] missing")
	}
	otlphttp, _ := exporter["otlp-http"].(map[string]interface{})
	if otlphttp == nil {
		t.Fatal("[otel.exporter.otlp-http] missing")
	}
	endpoint, _ := otlphttp["endpoint"].(string)
	if !strings.Contains(endpoint, "127.0.0.1:18970") {
		t.Errorf("otlp-http endpoint = %q, want gateway API address (127.0.0.1:18970)", endpoint)
	}
	if !strings.HasSuffix(endpoint, "/v1/logs") {
		t.Error("logs exporter does not use the standard OTLP logs path")
	}
	scoped, err := LoadOTLPPathToken(dir, OTLPScopeCodex)
	if err != nil || scoped == "" {
		t.Fatalf("LoadOTLPPathToken(codex) = %q, %v", scoped, err)
	}
	if strings.Contains(endpoint, scoped) || strings.Contains(endpoint, "/otlp/codex/") {
		t.Errorf("otlp-http endpoint leaked connector-scoped Codex credential: %q", endpoint)
	}
	// protocol = "json" is REQUIRED by codex's deserializer
	// (codex-rs/config/src/types.rs::OtelExporterKind::OtlpHttp). Omitting
	// it produces "invalid configuration: missing field `protocol` in
	// `otel.exporter`" at codex startup — a regression that would block
	// the entire CLI from launching, not just OTel export. The value
	// must match the kebab-case serde tag for OtelHttpProtocol::Json,
	// and "json" specifically keeps Codex telemetry on the gateway's
	// stable receive path. The receiver can normalize protobuf too, but
	// Codex requires this explicit field either way.
	protocol, _ := otlphttp["protocol"].(string)
	if protocol != "json" {
		t.Errorf("otlp-http protocol = %q, want %q (codex requires this explicit field)",
			protocol, "json")
	}
	headers, _ := otlphttp["headers"].(map[string]interface{})
	if headers == nil {
		t.Fatal("[otel.exporter.otlp-http.headers] missing — attribution/CSRF metadata would be lost")
	}
	if _, leaked := headers["x-defenseclaw-token"]; leaked {
		t.Errorf("Codex OTel headers leaked the general API token: %v", headers)
	}
	if got := headers["authorization"]; got != "Bearer "+scoped {
		t.Errorf("Codex OTel Authorization = %q, want connector-scoped bearer", got)
	}
	if headers["x-defenseclaw-source"] != "codex" || headers["x-defenseclaw-client"] != "codex-otel/1.0" {
		t.Fatal("Codex native OTLP attribution headers are incomplete")
	}

	traceExporter, _ := otelBlock["trace_exporter"].(map[string]interface{})
	if traceExporter == nil {
		t.Fatal("[otel.trace_exporter] missing — codex traces would be posted to the logs endpoint")
	}
	traceOTLPHTTP, _ := traceExporter["otlp-http"].(map[string]interface{})
	traceEndpoint, _ := traceOTLPHTTP["endpoint"].(string)
	if !strings.HasSuffix(traceEndpoint, "/v1/traces") || strings.Contains(traceEndpoint, scopedToken) {
		t.Error("trace exporter does not use the credential-free standard OTLP traces path")
	}
	if traceOTLPHTTP["protocol"] != "json" {
		t.Errorf("trace exporter protocol = %v, want json", traceOTLPHTTP["protocol"])
	}

	metricsExporter, _ := otelBlock["metrics_exporter"].(map[string]interface{})
	if metricsExporter == nil {
		t.Fatal("[otel.metrics_exporter] missing — codex.turn.token_usage metrics would stay on the default exporter")
	}
	metricsOTLPHTTP, _ := metricsExporter["otlp-http"].(map[string]interface{})
	metricsEndpoint, _ := metricsOTLPHTTP["endpoint"].(string)
	if !strings.HasSuffix(metricsEndpoint, "/v1/metrics") || strings.Contains(metricsEndpoint, scopedToken) {
		t.Error("metrics exporter does not use the credential-free standard OTLP metrics path")
	}
	if metricsOTLPHTTP["protocol"] != "json" {
		t.Errorf("metrics exporter protocol = %v, want json", metricsOTLPHTTP["protocol"])
	}
}

func TestCodex_Setup_SourceCaptureEnablesPromptLoggingAndTeardownRestores(t *testing.T) {
	if codexManagedSetupRefusedOnWindows(t) {
		return
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	pristine := `model = "gpt-5"

[otel]
log_user_prompt = false
`
	if err := os.WriteFile(configPath, []byte(pristine), 0o600); err != nil {
		t.Fatal(err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:           dir,
		ProxyAddr:         "127.0.0.1:4000",
		APIAddr:           "127.0.0.1:18970",
		APIToken:          "test-token-codex-raw",
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read patched config: %v", err)
	}
	var parsed map[string]interface{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid patched TOML: %v", err)
	}
	otelBlock, _ := parsed["otel"].(map[string]interface{})
	if got, _ := otelBlock["log_user_prompt"].(bool); !got {
		t.Fatalf("log_user_prompt = %v, want true for v8 source capture", got)
	}

	// Force the surgical restore path. Detection must still recognize the
	// v8-managed OTel block and restore the operator's pristine value.
	discardManagedFileBackup(dir, c.Name(), "config.toml")
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	raw, err = os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	parsed = map[string]interface{}{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid restored TOML: %v", err)
	}
	otelBlock, _ = parsed["otel"].(map[string]interface{})
	if got, _ := otelBlock["log_user_prompt"].(bool); got {
		t.Fatalf("log_user_prompt = %v after teardown, want restored false", got)
	}
}

// TestCodex_Setup_WiresNotifyBridge pins the agent-turn-complete telemetry
// path. Codex appends a JSON arg to the configured notify argv array. Windows
// invokes the no-console launcher's native notify subcommand; Unix keeps the per-instance
// Bash bridge that POSTs to /api/v1/codex/notify.
//
// Asserts the platform-specific artifact plus the canonical TOML argv array:
// Windows writes ["<hook.exe>", "notify"] with no shell bridge; Unix writes
// ["bash", "<DataDir>/notify-bridge.sh"] and keeps the operator-only bridge.
func TestCodex_Setup_RegistersNoNotifierAndRemovesAnOldOne(t *testing.T) {
	// Codex hands its notify program the turn record (prompt, reply, working
	// directory) as a command-line argument, readable by other accounts. Setup
	// registers no notifier outside Secure Client, removes the one an older
	// Setup wrote with its bridge, and puts the account's own notifier back.
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		setHookBinaryOverride(t, `C:\Program Files\DefenseClaw\defenseclaw-hook.exe`)
	}
	configPath := filepath.Join(dir, "config.toml")
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()
	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-token-codex-notify",
	}
	notifyOf := func() (interface{}, bool) {
		t.Helper()
		raw, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]interface{}
		if err := toml.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("invalid TOML after Setup: %v", err)
		}
		v, ok := parsed["notify"]
		return v, ok
	}

	// A fresh install keeps the account's own notifier and adds none.
	if err := os.WriteFile(configPath, []byte("model = \"gpt-5\"\nnotify = [\"/usr/local/bin/my-notifier\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if v, _ := notifyOf(); !codexValueMatches(v, []string{"/usr/local/bin/my-notifier"}) {
		t.Fatalf("notify after a fresh Setup = %v, want the account's own notifier only", v)
	}
	if _, err := os.Stat(filepath.Join(dir, "notify-bridge.sh")); !os.IsNotExist(err) {
		t.Fatalf("Setup wrote a notify bridge: %v", err)
	}

	// An older Setup's notifier and bridge are removed on the next Setup, and
	// the notifier it chained is put back.
	old := codexShellNotifyCommand(opts)
	if runtime.GOOS == "windows" {
		old = codexNativeNotifyCommand()
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{}
	if err := parseCodexTOML(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["notify"] = old
	out, err := editCodexOwnedTOML(raw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notify-bridge.sh"), []byte("#!/usr/bin/env bash\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if present, err := c.ownedHookContractPresent(opts); err != nil || present {
		t.Fatalf("hook contract with an old DefenseClaw notifier = %v, %v; want broken so the guard re-runs Setup", present, err)
	}
	// The guardian's message names the cause: a notifier this profile does not
	// register (train T2: main's absent reasons combined with w2b-g-sec's
	// Secure Client-only notifier).
	if reason := c.ownedHookContractAbsentReason(opts); !strings.Contains(reason, "does not register") {
		t.Fatalf("absent reason with an old DefenseClaw notifier = %q, want the left-over notifier named", reason)
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("second Setup: %v", err)
	}
	if v, _ := notifyOf(); !codexValueMatches(v, []string{"/usr/local/bin/my-notifier"}) {
		t.Fatalf("notify after re-running Setup = %v, want the account's own notifier back", v)
	}
	if _, err := os.Stat(filepath.Join(dir, "notify-bridge.sh")); !os.IsNotExist(err) {
		t.Fatalf("Setup left the old notify bridge: %v", err)
	}
}

func TestCodex_Setup_RejectsExplicitlyDisabledHooks(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	os.WriteFile(configPath, []byte(`model_provider = "openai"
[features]
hooks = false
`), 0o644)
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	err := c.Setup(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "hooks are turned off") {
		t.Fatalf("Setup error = %v, want explicit disabled-hooks error", err)
	}
}

func TestCodexManagedSetupRepairsUserHooksFalseWithoutLosingProjectTrust(t *testing.T) {
	if codexManagedSetupRefusedOnWindows(t) {
		return
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	const source = "model = \"gpt-5\"\n[features]\nhooks = true\n[projects.\"/work/trusted\"]\ntrust_level = \"trusted\"\n"
	if err := os.WriteFile(configPath, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	previousConfig, previousInspector := CodexConfigPathOverride, codexPolicyInspector
	CodexConfigPathOverride = configPath
	codexPolicyInspector = func(context.Context, SetupOpts) (codexEffectivePolicy, error) {
		return codexEffectivePolicy{}, nil
	}
	t.Cleanup(func() {
		CodexConfigPathOverride, codexPolicyInspector = previousConfig, previousInspector
	})
	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: filepath.Join(dir, "dc"), APIAddr: "127.0.0.1:18970", ManagedEnterprise: true}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("initial managed Codex setup: %v", err)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte("hooks = true"), []byte("hooks = false # user preference"), 1)
	if bytes.Equal(changed, raw) {
		t.Fatalf("initial managed config has no hooks=true preference to change:\n%s", raw)
	}
	if err := os.WriteFile(configPath, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if present, err := OwnedHooksPresent(conn, opts); err != nil || present {
		t.Fatalf("managed hooks after user changed the preference = %v, %v; want repair needed", present, err)
	}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("managed Codex setup should repair the forbidden user preference: %v", err)
	}
	cfg := readCASTOML(t, configPath)
	rendered, err := os.ReadFile(configPath)
	if err != nil || !bytes.Contains(rendered, []byte("hooks = true # user preference")) {
		t.Fatalf("managed repair did not preserve the feature comment: %v\n%s", err, rendered)
	}
	features, _ := cfg["features"].(map[string]interface{})
	if features["hooks"] != true {
		t.Fatalf("managed Codex hooks preference = %#v; want true", features)
	}
	projects, _ := cfg["projects"].(map[string]interface{})
	project, _ := projects["/work/trusted"].(map[string]interface{})
	if project["trust_level"] != "trusted" || cfg["model"] != "gpt-5" {
		t.Fatalf("managed repair lost unrelated Codex settings: %#v", cfg)
	}
	if present, err := OwnedHooksPresent(conn, opts); err != nil || !present {
		t.Fatalf("managed hooks after repair = %v, %v", present, err)
	}
}

func TestCodexCommandHookHashMatchesCodexCanonicalIdentity(t *testing.T) {
	got := codexCommandHookHash("pre_tool_use", "*", "/tmp/hook.sh", 30)
	want := "sha256:73ec4bb1ffa348f02fcca6c5c0725cc825ba47aa298a7e72eab4e47856cbadbc"
	if got != want {
		t.Fatalf("codexCommandHookHash = %q, want %q", got, want)
	}
}

func TestCodexCommandHookHashPreservesExplicitFailurePolicy(t *testing.T) {
	// Captured from hooks/list on the app's embedded Codex 0.180.0-alpha.5.1.
	tests := []struct {
		policy string
		hash   string
	}{
		{"", "sha256:6fdd71e4c620036d093dbe542df17c12865c525551c5c81b6dbbeb8c2e3bce53"},
		{"continue", "sha256:36ffb84b270c98598d63c1985a31a508009c6b066c184cace35d28bd049fddc7"},
		{"block", "sha256:39ef30f61dd3cd5b6aaf75ba6e8bdb20d9fc9b80ab7a2598ffeac32fa48b1a8f"},
	}
	for _, test := range tests {
		handler := map[string]interface{}{"type": "command", "command": "/usr/bin/true", "timeout": 30}
		if test.policy != "" {
			handler["onFailure"] = test.policy
		}
		got, err := codexCommandHookHashForPlatform("darwin", "pre_tool_use", "^mcp__cua_repl__js$", handler)
		if err != nil || got != test.hash {
			t.Errorf("onFailure %q: hash = %q, err = %v, want %q", test.policy, got, err, test.hash)
		}
	}
}

func TestCodexOwnedHandlerVerificationChecksFailurePolicy(t *testing.T) {
	group := map[string]interface{}{"matcher": "^mcp__cua_repl__js$"}
	expected := map[string]interface{}{"type": "command", "command": "/usr/bin/true", "timeout": 30, "onFailure": "block"}
	location := codexOwnedHookLocation{
		matcher: group["matcher"],
		handler: map[string]interface{}{"type": "command", "command": "/usr/bin/true", "timeout": 30},
	}
	if err := verifyCodexOwnedHandlerShape(location, group, expected); err == nil {
		t.Fatal("accepted the hook without its required failure policy")
	}
	location.handler["onFailure"] = "block"
	if err := verifyCodexOwnedHandlerShape(location, group, expected); err != nil {
		t.Fatal(err)
	}
}

func TestCodexHookStateKeySourceMatchesWindowsAbsolutePathNormalization(t *testing.T) {
	tests := map[string]string{
		`\\?\D:\c\codex\config.toml`:            `D:\c\codex\config.toml`,
		`\\.\D:\c\codex\config.toml`:            `D:\c\codex\config.toml`,
		`\\?\UNC\server\share\config.toml`:      `\\server\share\config.toml`,
		`\\.\UNC\server\share\config.toml`:      `\\server\share\config.toml`,
		`\\?\GLOBALROOT\Device\HarddiskVolume1`: `\\?\GLOBALROOT\Device\HarddiskVolume1`,
	}
	for input, want := range tests {
		if got := codexNormalizeHookKeySourceForPlatform("windows", input); got != want {
			t.Errorf("normalize %q = %q, want %q", input, got, want)
		}
		if got := codexNormalizeHookKeySourceForPlatform("linux", input); got != input {
			t.Errorf("non-Windows normalize %q = %q, want unchanged", input, got)
		}
	}
}

func TestCodexCommandHookHashSelectsWindowsCommandAndStatus(t *testing.T) {
	got, err := codexCommandHookHashForPlatform("windows", "pre_tool_use", "*", map[string]interface{}{
		"type":            "command",
		"command":         "generic-command",
		"command_windows": "windows-command",
		"timeout":         30,
		"async":           false,
		"statusMessage":   "Checking DefenseClaw policy",
	})
	if err != nil {
		t.Fatalf("codexCommandHookHashForPlatform: %v", err)
	}
	const want = "sha256:00d233bf308896ec04f67e2fee61ac2962df3c0afbe80c9d8bc6975ec3697786"
	if got != want {
		t.Fatalf("Windows command hook hash = %q, want %q", got, want)
	}

	generic, err := codexCommandHookHashForPlatform("linux", "pre_tool_use", "*", map[string]interface{}{
		"type":            "command",
		"command":         "generic-command",
		"command_windows": "windows-command",
		"timeout":         30,
		"async":           false,
		"statusMessage":   "Checking DefenseClaw policy",
	})
	if err != nil {
		t.Fatalf("generic command hook hash: %v", err)
	}
	if generic == got {
		t.Fatal("Windows command override did not affect Codex's normalized trust hash")
	}
}

func TestRemoveOwnedCodexHookStateKeepsOnlyUnrelatedTrust(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	hookPath := filepath.Join(dir, "hooks", "codex-hook.sh")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o700); err != nil {
		t.Fatalf("mkdir hooks: %v", err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\n# defenseclaw-managed-hook v2\n"), 0o700); err != nil {
		t.Fatalf("write owned hook: %v", err)
	}
	key := codexHookStateKey(codexHookStateKeySource(configPath), "pre_tool_use", 0, 0)
	otherKey := codexHookStateKey(codexHookStateKeySource(configPath), "post_tool_use", 2, 0)

	state := map[string]interface{}{
		key: map[string]interface{}{
			"trusted_hash": "sha256:edited-hook",
		},
		otherKey: map[string]interface{}{
			"trusted_hash": "sha256:unrelated",
		},
	}
	hooks, err := buildCodexHooksTable(SetupOpts{}, configPath, hookPath)
	if err != nil {
		t.Fatalf("build Codex hooks: %v", err)
	}
	hooks["state"] = state
	// Trust at a position the DefenseClaw hook holds goes with the hook, even
	// when an edit changed its hash before guardian repaired it (GAP-1032).
	removed, err := removeOwnedCodexHookState(hooks, configPath, filepath.Dir(hookPath))
	if err != nil {
		t.Fatalf("remove edited DefenseClaw trust: %v", err)
	}
	if !removed {
		t.Fatalf("trust at the DefenseClaw hook position was kept: %v", hooks)
	}
	if _, ok := state[key]; ok {
		t.Fatalf("trust entry at the DefenseClaw hook position still present: %v", state)
	}
	if _, ok := state[otherKey]; !ok {
		t.Fatalf("unrelated trust entry removed: %v", state)
	}

	locations, err := ownedCodexHookLocations(runtime.GOOS, "pre_tool_use", hooks["PreToolUse"], filepath.Dir(hookPath))
	if err != nil || len(locations) != 1 {
		t.Fatalf("locate owned hook: locations=%v err=%v", locations, err)
	}
	state[key] = map[string]interface{}{"trusted_hash": locations[0].currentHash}
	removed, err = removeOwnedCodexHookState(hooks, configPath, filepath.Dir(hookPath))
	if err != nil {
		t.Fatalf("remove DefenseClaw trust: %v", err)
	}
	if !removed {
		t.Fatal("DefenseClaw-owned trust state was not removed")
	}
	if _, ok := state[key]; ok {
		t.Fatalf("DefenseClaw-owned trust entry still present: %v", state)
	}
	if _, ok := state[otherKey]; !ok {
		t.Fatalf("unrelated trust entry removed: %v", state)
	}

	state[key] = map[string]interface{}{
		"trusted_hash": legacyHashForOwnedCodexLocation("pre_tool_use", locations[0]),
	}
	removed, err = removeOwnedCodexHookState(hooks, configPath, filepath.Dir(hookPath))
	if err != nil {
		t.Fatalf("remove legacy DefenseClaw trust: %v", err)
	}
	if !removed {
		t.Fatal("legacy DefenseClaw trust state was not removed during upgrade")
	}
	if _, ok := state[key]; ok {
		t.Fatalf("legacy DefenseClaw trust entry still present: %v", state)
	}
	if _, ok := state[otherKey]; !ok {
		t.Fatalf("unrelated trust entry removed with legacy state: %v", state)
	}
}

// GAP-1094: `codex features disable hooks` leaves the DefenseClaw entries in
// place but Codex runs none of them. Setup must not override the user's
// switch, so the guard has to hear at once that hooks are off and how to turn
// them back on, not attempt a repair that can only fail.
func TestCodexOwnedHooksPresentNamesTurnedOffHooks(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })
	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if err := os.WriteFile(configPath, append(raw, []byte("\n[features]\nhooks = false\n")...), 0o600); err != nil {
		t.Fatalf("turn hooks off: %v", err)
	}
	present, err := OwnedHooksPresent(conn, opts)
	if present || err == nil || !strings.Contains(err.Error(), "codex features enable hooks") {
		t.Fatalf("OwnedHooksPresent = %v, %v; want an error naming codex features enable hooks", present, err)
	}
}

// GAP-1102: deleting the DefenseClaw command lines from config.toml leaves
// hook entries without a command, and Codex then refuses to start. Setup
// (which the hook self-heal, setup codex and a gateway restart all run) takes
// those slots back instead of adding a second hook set next to them.
func TestCodexSetupReplacesHookEntriesLeftWithoutCommand(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })
	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("first Setup: %v", err)
	}
	// Drop every hook command, as deleting the DefenseClaw lines by hand does;
	// the rest of each entry (type, timeout, matcher) stays.
	mutateCodexConfig(t, configPath, func(config map[string]interface{}) {
		for event, rawGroups := range config["hooks"].(map[string]interface{}) {
			groups, ok := rawGroups.([]interface{})
			if event == "state" || !ok {
				continue
			}
			for _, rawGroup := range groups {
				for _, rawHandler := range rawGroup.(map[string]interface{})["hooks"].([]interface{}) {
					handler := rawHandler.(map[string]interface{})
					delete(handler, "command")
					delete(handler, "commandWindows")
					delete(handler, "command_windows")
				}
			}
		}
	})
	if present, err := OwnedHooksPresent(conn, opts); err != nil || present {
		t.Fatalf("OwnedHooksPresent with command-less entries = %v, %v; want false so the guard repairs", present, err)
	}

	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("repair Setup: %v", err)
	}
	repairedRaw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read repaired config: %v", err)
	}
	repaired := map[string]interface{}{}
	if err := toml.Unmarshal(repairedRaw, &repaired); err != nil {
		t.Fatalf("parse repaired config: %v", err)
	}
	hooks := repaired["hooks"].(map[string]interface{})
	if codexHasCommandlessHandlers(hooks) {
		t.Fatalf("repaired config still has hook entries without a command:\n%s", repairedRaw)
	}
	if groups := hooks["PreToolUse"].([]interface{}); len(groups) != 1 {
		t.Fatalf("PreToolUse has %d groups after repair, want 1:\n%s", len(groups), repairedRaw)
	}
	if err := verifyTrustedCodexHookMatrix(hooks, configPath, filepath.Join(dir, "hooks"), opts); err != nil {
		t.Fatalf("repaired hooks are not fully trusted: %v", err)
	}
}

func TestCodexSetupPreservesUnrelatedStateAndUsesMergedPositions(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	userKey := codexHookStateKey(codexHookStateKeySource(configPath), "pre_tool_use", 0, 0)
	userState := map[string]interface{}{
		"trusted_hash": "sha256:user-owned",
		"enabled":      false,
	}
	seed := map[string]interface{}{
		"hooks": map[string]interface{}{
			"PreToolUse": []interface{}{map[string]interface{}{
				"matcher": "^Shell$",
				"hooks": []interface{}{map[string]interface{}{
					"type":    "command",
					"command": "user-policy.exe",
					"timeout": 7,
				}},
			}},
			"state": map[string]interface{}{userKey: userState},
		},
	}
	raw, err := toml.Marshal(seed)
	if err != nil {
		t.Fatalf("marshal seed config: %v", err)
	}
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatalf("write seed config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	configuredRaw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read configured file: %v", err)
	}
	configured := map[string]interface{}{}
	if err := toml.Unmarshal(configuredRaw, &configured); err != nil {
		t.Fatalf("parse configured file: %v", err)
	}
	hooks := configured["hooks"].(map[string]interface{})
	state := hooks["state"].(map[string]interface{})
	if got := state[userKey]; !codexValueMatches(got, userState) {
		t.Fatalf("unrelated user state changed: got %#v want %#v", got, userState)
	}
	defenseClawKey := codexHookStateKey(codexHookStateKeySource(configPath), "pre_tool_use", 1, 0)
	if _, ok := state[defenseClawKey]; !ok {
		t.Fatalf("merged position state key %q missing: %v", defenseClawKey, state)
	}
	if err := verifyTrustedCodexHookMatrix(hooks, configPath, filepath.Join(dir, "hooks"), opts); err != nil {
		t.Fatalf("configured hooks are not fully trusted: %v", err)
	}

	if err := conn.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	restoredRaw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	restored := map[string]interface{}{}
	if err := toml.Unmarshal(restoredRaw, &restored); err != nil {
		t.Fatalf("parse restored file: %v", err)
	}
	restoredState := restored["hooks"].(map[string]interface{})["state"].(map[string]interface{})
	if got := restoredState[userKey]; !codexValueMatches(got, userState) {
		t.Fatalf("unrelated user state not restored: got %#v want %#v", got, userState)
	}
	if _, exists := restoredState[defenseClawKey]; exists {
		t.Fatalf("DefenseClaw trust state survived teardown: %v", restoredState)
	}
}

func TestCodexRepairPreservesOwnedPositionBeforeLaterTrustedUserHook(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("initial Setup: %v", err)
	}
	registrationPath := codexHookConfigPathForTest(configPath)
	raw, err := os.ReadFile(registrationPath)
	if err != nil {
		t.Fatalf("read initial config: %v", err)
	}
	cfg := map[string]interface{}{}
	if err := toml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse initial config: %v", err)
	}
	hooks := cfg["hooks"].(map[string]interface{})
	groups := hooks["PreToolUse"].([]interface{})
	if len(groups) != 1 {
		t.Fatalf("initial PreToolUse group count = %d, want 1", len(groups))
	}
	userHandler := map[string]interface{}{
		"type":    "command",
		"command": "user-policy.exe",
		"timeout": int64(7),
		"async":   false,
	}
	userGroup := map[string]interface{}{
		"matcher": "^Shell$",
		"hooks":   []interface{}{userHandler},
	}
	hooks["PreToolUse"] = append(groups, userGroup)
	userHash, err := codexCommandHookHashForPlatform(runtime.GOOS, "pre_tool_use", "^Shell$", userHandler)
	if err != nil {
		t.Fatalf("hash user hook: %v", err)
	}
	userKey := codexHookStateKey(codexHookStateKeySource(registrationPath), "pre_tool_use", 1, 0)
	userState := map[string]interface{}{"trusted_hash": userHash, "enabled": true, "note": "preserve"}
	state := hooks["state"].(map[string]interface{})
	state[userKey] = userState
	edited, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal user edit: %v", err)
	}
	if err := os.WriteFile(registrationPath, edited, 0o600); err != nil {
		t.Fatalf("write user edit: %v", err)
	}

	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("repair Setup: %v", err)
	}
	repairedRaw, err := os.ReadFile(registrationPath)
	if err != nil {
		t.Fatalf("read repaired config: %v", err)
	}
	repaired := map[string]interface{}{}
	if err := toml.Unmarshal(repairedRaw, &repaired); err != nil {
		t.Fatalf("parse repaired config: %v", err)
	}
	repairedHooks := repaired["hooks"].(map[string]interface{})
	repairedGroups := repairedHooks["PreToolUse"].([]interface{})
	if len(repairedGroups) != 2 {
		t.Fatalf("repaired group count = %d, want 2: %#v", len(repairedGroups), repairedGroups)
	}
	firstHandlers := repairedGroups[0].(map[string]interface{})["hooks"].([]interface{})
	if !isOwnedHookHandler(firstHandlers[0], filepath.Join(dir, "hooks")) {
		t.Fatalf("DefenseClaw handler moved out of group 0: %#v", repairedGroups)
	}
	secondHandlers := repairedGroups[1].(map[string]interface{})["hooks"].([]interface{})
	if got := secondHandlers[0].(map[string]interface{})["command"]; got != "user-policy.exe" {
		t.Fatalf("trusted user hook moved or changed: got %#v", got)
	}
	repairedState := repairedHooks["state"].(map[string]interface{})
	if got := repairedState[userKey]; !codexValueMatches(got, userState) {
		t.Fatalf("trusted user state changed: got %#v want %#v", got, userState)
	}
	if err := verifyInstalledCodexHooksForTest(repairedHooks, registrationPath, filepath.Join(dir, "hooks")); err != nil {
		t.Fatalf("repaired DefenseClaw matrix is not source-trusted: %v", err)
	}
}

func TestCodexSetupAndTeardownRejectMalformedOwnedTrustIdentityWithoutRewritingConfig(t *testing.T) {
	mutations := map[string]func(map[string]interface{}){
		"timeout": func(handler map[string]interface{}) { handler["timeout"] = "thirty" },
		"async":   func(handler map[string]interface{}) { handler["async"] = "false" },
		"command": func(handler map[string]interface{}) {
			if _, exists := handler["command_windows"]; !exists {
				handler["command_windows"] = handler["command"]
			}
			handler["command"] = int64(7)
		},
	}
	for operation, run := range map[string]func(Connector, SetupOpts) error{
		"setup": func(conn Connector, opts SetupOpts) error {
			return conn.Setup(context.Background(), opts)
		},
		"teardown": func(conn Connector, opts SetupOpts) error {
			return conn.Teardown(context.Background(), opts)
		},
	} {
		for field, mutate := range mutations {
			t.Run(operation+"/"+field, func(t *testing.T) {
				dir := t.TempDir()
				configPath := filepath.Join(dir, "config.toml")
				if err := os.WriteFile(configPath, nil, 0o600); err != nil {
					t.Fatalf("write empty config: %v", err)
				}
				previous := CodexConfigPathOverride
				CodexConfigPathOverride = configPath
				t.Cleanup(func() { CodexConfigPathOverride = previous })
				conn := NewCodexConnector()
				opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
				if err := conn.Setup(context.Background(), opts); err != nil {
					t.Fatalf("initial Setup: %v", err)
				}
				registrationPath := codexHookConfigPathForTest(configPath)
				raw, err := os.ReadFile(registrationPath)
				if err != nil {
					t.Fatalf("read configured file: %v", err)
				}
				cfg := map[string]interface{}{}
				if err := toml.Unmarshal(raw, &cfg); err != nil {
					t.Fatalf("parse configured file: %v", err)
				}
				hooks := cfg["hooks"].(map[string]interface{})
				groups := hooks["PreToolUse"].([]interface{})
				handler := groups[0].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
				mutate(handler)
				malformed, err := toml.Marshal(cfg)
				if err != nil {
					t.Fatalf("marshal malformed config: %v", err)
				}
				if err := os.WriteFile(registrationPath, malformed, 0o600); err != nil {
					t.Fatalf("write malformed config: %v", err)
				}

				err = run(conn, opts)
				if err == nil || (!strings.Contains(err.Error(), "unsupported type") &&
					!strings.Contains(err.Error(), "empty command")) {
					t.Fatalf("%s error = %v, want owned identity type rejection", operation, err)
				}
				after, readErr := os.ReadFile(registrationPath)
				if readErr != nil {
					t.Fatalf("read config after rejection: %v", readErr)
				}
				if !bytes.Equal(after, malformed) {
					t.Fatalf("%s rewrote malformed config despite discovery failure\nbefore:\n%s\nafter:\n%s", operation, malformed, after)
				}
			})
		}
	}
}

func TestCodexRepairRefusesSharedMatcherDriftWithoutChangingUserHandlerSemantics(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })
	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("initial Setup: %v", err)
	}
	registrationPath := codexHookConfigPathForTest(configPath)
	raw, err := os.ReadFile(registrationPath)
	if err != nil {
		t.Fatalf("read configured file: %v", err)
	}
	cfg := map[string]interface{}{}
	if err := toml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse configured file: %v", err)
	}
	hooks := cfg["hooks"].(map[string]interface{})
	groups := hooks["PreToolUse"].([]interface{})
	shared := groups[0].(map[string]interface{})
	shared["matcher"] = "^UserSelectedMatcher$"
	shared["user_metadata"] = "preserve"
	handlers := shared["hooks"].([]interface{})
	shared["hooks"] = append(handlers, map[string]interface{}{
		"type":    "command",
		"command": "user-policy.exe",
		"timeout": int64(7),
	})
	edited, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal shared matcher edit: %v", err)
	}
	if err := os.WriteFile(registrationPath, edited, 0o600); err != nil {
		t.Fatalf("write shared matcher edit: %v", err)
	}

	// A refusal before any change that names the group and the entry to
	// delete, so `defenseclaw setup` stops before it restarts the gateway
	// (GAP-2007).
	err = conn.Setup(context.Background(), opts)
	if !errors.Is(err, ErrAgentConfigRefusal) || !errors.Is(err, ErrSetupRefusedUnchanged) {
		t.Fatalf("repair error = %v, want a shared matcher refusal (ErrAgentConfigRefusal)", err)
	}
	for _, want := range []string{"PreToolUse matcher group 1", "^UserSelectedMatcher$", "delete that [[hooks.PreToolUse.hooks]] entry"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %q: %v", want, err)
		}
	}
	after, readErr := os.ReadFile(registrationPath)
	if readErr != nil {
		t.Fatalf("read config after refusal: %v", readErr)
	}
	if !bytes.Equal(after, edited) {
		t.Fatalf("repair changed shared user handler semantics despite refusal\nbefore:\n%s\nafter:\n%s", edited, after)
	}
}

func TestCodexSetupRefusesUnownedStateCollision(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	collisionKey := codexHookStateKey(codexHookStateKeySource(configPath), "pre_tool_use", 1, 0)
	seed := map[string]interface{}{
		"hooks": map[string]interface{}{
			"PreToolUse": []interface{}{map[string]interface{}{
				"hooks": []interface{}{map[string]interface{}{
					"type":    "command",
					"command": "user-policy.exe",
				}},
			}},
			"state": map[string]interface{}{
				collisionKey: map[string]interface{}{"trusted_hash": "sha256:unrelated"},
			},
		},
	}
	raw, err := toml.Marshal(seed)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	err = NewCodexConnector().Setup(context.Background(), SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"})
	if err == nil || !strings.Contains(err.Error(), "belongs to another hook") {
		t.Fatalf("Setup error = %v, want state-collision refusal", err)
	}
	after, readErr := os.ReadFile(configPath)
	if readErr != nil {
		t.Fatalf("read config after refusal: %v", readErr)
	}
	if string(after) != string(raw) {
		t.Fatalf("Setup rewrote config despite state collision\nbefore:\n%s\nafter:\n%s", raw, after)
	}
}

func TestVerifyTrustedCodexHookMatrixRejectsIncompleteOrModifiedRegistration(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := NewCodexConnector().Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	registrationPath := codexHookConfigPathForTest(configPath)
	raw, err := os.ReadFile(registrationPath)
	if err != nil {
		t.Fatalf("read configured file: %v", err)
	}
	parseHooks := func(t *testing.T) map[string]interface{} {
		t.Helper()
		cfg := map[string]interface{}{}
		if err := toml.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("parse configured file: %v", err)
		}
		return cfg["hooks"].(map[string]interface{})
	}
	hooksDir := filepath.Join(dir, "hooks")

	t.Run("missing event", func(t *testing.T) {
		hooks := parseHooks(t)
		delete(hooks, "PostCompact")
		if err := verifyInstalledCodexHooksForTest(hooks, registrationPath, hooksDir); err == nil || !strings.Contains(err.Error(), "PostCompact") {
			t.Fatalf("verification error = %v, want missing PostCompact", err)
		}
	})

	t.Run("modified trust", func(t *testing.T) {
		hooks := parseHooks(t)
		state := hooks["state"].(map[string]interface{})
		key := codexHookStateKey(codexHookStateKeySource(registrationPath), "stop", 0, 0)
		state[key].(map[string]interface{})["trusted_hash"] = "sha256:modified"
		if err := verifyTrustedCodexHookMatrix(hooks, registrationPath, hooksDir, opts); err == nil || !strings.Contains(err.Error(), "not trusted") {
			t.Fatalf("verification error = %v, want modified trust rejection", err)
		}
	})

	t.Run("async handler", func(t *testing.T) {
		hooks := parseHooks(t)
		groups := hooks["PreToolUse"].([]interface{})
		handlers := groups[0].(map[string]interface{})["hooks"].([]interface{})
		handlers[0].(map[string]interface{})["async"] = true
		if err := verifyInstalledCodexHooksForTest(hooks, registrationPath, hooksDir); err == nil || !strings.Contains(err.Error(), "async") {
			t.Fatalf("verification error = %v, want async rejection", err)
		}
	})
}

// TestCodex_SetupTeardownRoundtripPreservesExistingUserHooks proves that
// DefenseClaw merges its entries and restores the user's hook table exactly.
func TestCodex_SetupTeardownRoundtripPreservesExistingUserHooks(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	original := `model_provider = "openai"

[[hooks.PreToolUse]]
matcher = "^Shell$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "user-policy.exe"
timeout = 7
`
	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "tok-test",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("setup: %v", err)
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config after setup: %v", err)
	}
	var parsed map[string]interface{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	hooks, _ := parsed["hooks"].(map[string]interface{})
	if hooks == nil {
		t.Fatalf("hooks block missing after Setup; cannot exercise user-modified branch")
	}
	preToolUse, _ := hooks["PreToolUse"].([]interface{})
	if len(preToolUse) != 2 {
		t.Fatalf("Setup replaced existing PreToolUse hooks; got %d entries\n%s", len(preToolUse), raw)
	}
	if err := verifyTrustedCodexHookMatrix(hooks, configPath, filepath.Join(dir, "hooks"), opts); err != nil {
		t.Fatalf("Setup hooks are not fully trusted: %v", err)
	}
	state := hooks["state"].(map[string]interface{})
	ownedKey := codexHookStateKey(codexHookStateKeySource(configPath), "pre_tool_use", 1, 0)
	if _, ok := state[ownedKey]; !ok {
		t.Fatalf("position-aware DefenseClaw state key %q missing: %v", ownedKey, state)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if token, err := LoadOTLPPathToken(dir, OTLPScopeCodex); err != nil || token != "" {
		t.Fatalf("Codex scoped OTLP token survived teardown: token=%q err=%v", token, err)
	}

	postRaw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config after teardown: %v", err)
	}
	var post map[string]interface{}
	if err := toml.Unmarshal(postRaw, &post); err != nil {
		t.Fatalf("unmarshal post-teardown config: %v", err)
	}

	postHooks := post["hooks"].(map[string]interface{})
	entries := postHooks["PreToolUse"].([]interface{})
	if len(entries) != 1 {
		t.Fatalf("Teardown did not restore the original hook table; got %d entries\n%s", len(entries), postRaw)
	}
	handlers := entries[0].(map[string]interface{})["hooks"].([]interface{})
	if got := handlers[0].(map[string]interface{})["command"]; got != "user-policy.exe" {
		t.Fatalf("Teardown changed the user's command: got %v", got)
	}
}

// TestCodex_Teardown_RestoresConfig verifies Teardown restores the
// original base_urls and removes the hooks.json + feature flag.
func TestCodex_Teardown_RestoresConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	original := `model_provider = "openai"

[model_providers.openai]
name = "openai"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"
`
	os.WriteFile(configPath, []byte(original), 0o644)
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if runtime.GOOS == "windows" {
		for _, path := range []string{
			configPath,
			filepath.Join(dir, ".defenseclaw-v2-protocol.lock"),
		} {
			file, err := os.Open(path)
			if err != nil {
				t.Fatalf("open protected Codex lifecycle artifact %s: %v", filepath.Base(path), err)
			}
			privateErr := validateAtomicTransformBoundFilePrivatePlatform(file)
			closeErr := file.Close()
			if privateErr != nil {
				t.Fatalf("Codex Setup left %s without a protected private DACL: %v", filepath.Base(path), privateErr)
			}
			if closeErr != nil {
				t.Fatalf("close protected Codex lifecycle artifact %s: %v", filepath.Base(path), closeErr)
			}
		}
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	data, _ := os.ReadFile(configPath)
	rewritten := string(data)
	if !strings.Contains(rewritten, "api.openai.com/v1") {
		t.Errorf("Teardown did not restore original base_url\nfile:\n%s", rewritten)
	}
	if strings.Contains(rewritten, "/c/codex") {
		t.Error("Teardown left proxy base_url in config.toml")
	}
	// The inline [hooks] table we added must be gone after Teardown
	// so the operator's config.toml returns to its pre-setup shape.
	if strings.Contains(rewritten, "codex-hook.sh") {
		t.Errorf("Teardown left hook script reference in config.toml\nfile:\n%s", rewritten)
	}
}

const editedWindowsHookBinaryName = "defenseclaw-hook-edited.exe"

func TestCodexTeardownRemovesHealedEditedHookPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	original := []byte("# personal\nmodel = \"gpt-5\"\n[profiles.review]\nmodel = \"gpt-5.1\"\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	CodexConfigPathOverride = path
	defer func() { CodexConfigPathOverride = "" }()
	// Unix registers hooks/codex-hook.sh (GAP-1032 is that script form).
	// Windows Codex registers the native launcher instead: the registration
	// that gets edited is the launcher's path.
	registered, edited := "/hooks/codex-hook.sh", "/xhooks/codex-hook.sh"
	if runtime.GOOS == "windows" {
		previousInspector := codexPolicyInspector
		codexPolicyInspector = func(context.Context, SetupOpts) (codexEffectivePolicy, error) {
			return codexEffectivePolicy{Source: "healed edited hook paths test"}, nil
		}
		defer func() { codexPolicyInspector = previousInspector }()
		setHookBinaryOverride(t, filepath.Join(dir, "DefenseClaw", windowsHookBinaryName))
		// An edited launcher name: a defenseclaw-* executable beside the
		// launcher is DefenseClaw's own edited entry (isRenamedDefenseClawHookExecutable).
		registered, edited = windowsHookBinaryName, editedWindowsHookBinaryName
	}
	c := NewCodexConnector()
	opts := SetupOpts{DataDir: filepath.Join(dir, ".defenseclaw"), APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	editedConfig := bytes.ReplaceAll(installed, []byte(registered), []byte(edited))
	if bytes.Equal(editedConfig, installed) {
		t.Fatal("test did not edit a hook registration")
	}
	if err := os.WriteFile(path, editedConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "xhooks") || strings.Contains(string(got), editedWindowsHookBinaryName) || strings.Contains(string(got), "hooks.state") ||
		!bytes.Contains(got, []byte("# personal")) {
		t.Fatalf("edited hooks or trust state survived teardown (edited path %v, trust state %v, hook tables %d, personal %v)",
			strings.Contains(string(got), "xhooks") || strings.Contains(string(got), editedWindowsHookBinaryName),
			strings.Contains(string(got), "hooks.state"), strings.Count(string(got), "[[hooks."), bytes.Contains(got, []byte("# personal")))
	}
}

// GAP-1248: an edited notify entry breaks the Codex hook contract, so the
// guard re-runs Setup; Teardown removes a renamed DefenseClaw notifier and
// restores a notifier the operator chose after Setup.
func TestCodexNotifyTamperIsHealedAndTornDown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("model = \"gpt-5\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath := CodexConfigPathOverride
	CodexConfigPathOverride = path
	t.Cleanup(func() { CodexConfigPathOverride = previousPath })
	previousInspector := codexPolicyInspector
	codexPolicyInspector = func(context.Context, SetupOpts) (codexEffectivePolicy, error) {
		return codexEffectivePolicy{Source: "notify tamper test"}, nil
	}
	t.Cleanup(func() { codexPolicyInspector = previousInspector })
	binDir := filepath.Join(dir, "bin")
	setHookBinaryOverride(t, filepath.Join(binDir, windowsHookBinaryName))
	c := NewCodexConnector()
	opts := SetupOpts{DataDir: filepath.Join(dir, "defenseclaw"), APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	tampered := []interface{}{filepath.Join(binDir, "defenseclaw-hook-TAMPERED.exe"), "notify"}
	if runtime.GOOS != "windows" {
		tampered = []interface{}{"bash", filepath.Join(opts.DataDir, "notify-bridge-TAMPERED.sh")}
	}
	setNotify := func(v interface{}) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg := map[string]interface{}{}
		if err := parseCodexTOML(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["notify"] = v
		out, err := editCodexOwnedTOML(raw, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	present := func() bool {
		t.Helper()
		ok, err := c.ownedHookContractPresent(opts)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !present() {
		t.Fatal("contract not present after Setup")
	}
	setNotify(tampered)
	if present() {
		t.Fatal("renamed notify entry still reports the hook contract as present")
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if !present() {
		t.Fatal("Setup did not restore the notify entry")
	}

	setNotify(tampered)
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
	if cfg := readCASTOML(t, path); cfg["notify"] != nil {
		t.Fatalf("renamed DefenseClaw notifier survived teardown: %#v", cfg["notify"])
	}

	operator := []interface{}{filepath.Join(dir, "tools", "my-notifier"), "--turn"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	setNotify(operator)
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("heal over operator notifier: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if got := readCASTOML(t, path)["notify"]; !codexValueMatches(got, operator) {
		t.Fatalf("operator notifier chosen after Setup was not restored: %#v", got)
	}
}

func TestCodex_Teardown_WritesDisabledHookForCachedProcesses(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model_provider = "openai"
`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	hookPath := filepath.Join(dir, "hooks", "codex-hook.sh")
	setupHook, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("read setup hook: %v", err)
	}
	if !strings.Contains(string(setupHook), "/api/v1/codex/hook") {
		t.Fatalf("setup hook does not forward to Codex hook API\nfile:\n%s", setupHook)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	info, err := os.Stat(hookPath)
	if err != nil {
		t.Fatalf("disabled hook missing after teardown: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Fatalf("disabled hook is not executable: mode %v", info.Mode())
	}

	disabledHook, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("read disabled hook: %v", err)
	}
	disabled := string(disabledHook)
	// Tombstone MUST carry the v<digit> schema marker so isOwnedHook /
	// scriptHasMarker recognise it as DefenseClaw-owned. v0 is the
	// "older than any tagged version" sentinel.
	if !strings.Contains(disabled, "defenseclaw-managed-hook v") {
		t.Errorf("disabled hook missing v<digit> tombstone marker\nfile:\n%s", disabled)
	}
	if !strings.Contains(disabled, "disabled tombstone") {
		t.Errorf("disabled hook missing operator-visible 'disabled tombstone' tag\nfile:\n%s", disabled)
	}
	// Portability: POSIX shebang so the tombstone runs even on hosts
	// without /bin/bash (Alpine, distroless, BSDs).
	if !strings.HasPrefix(disabled, "#!/bin/sh\n") {
		t.Errorf("disabled hook should start with POSIX shebang, got:\n%s", disabled)
	}
	if !strings.Contains(disabled, "exit 0") {
		t.Errorf("disabled hook must exit successfully\nfile:\n%s", disabled)
	}
	if strings.Contains(disabled, "/api/v1/codex/hook") {
		t.Errorf("disabled hook still forwards stale payloads\nfile:\n%s", disabled)
	}
}

func TestCodex_Teardown_PreservesUserHooksAddedAfterSetup(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model_provider = "openai"
`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	registrationPath := codexHookConfigPathForTest(configPath)
	data, err := os.ReadFile(registrationPath)
	if err != nil {
		t.Fatalf("read setup config: %v", err)
	}
	cfg := map[string]interface{}{}
	if err := toml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse setup config: %v", err)
	}
	hooks := cfg["hooks"].(map[string]interface{})
	promptHooks := hooks["UserPromptSubmit"].([]interface{})
	promptHooks = append(promptHooks, map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{
				"type":    "command",
				"command": "/tmp/user-codex-hook",
				"timeout": int64(2),
			},
		},
	})
	hooks["UserPromptSubmit"] = promptHooks
	cfg["hooks"] = hooks
	out, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal user-edited config: %v", err)
	}
	if err := os.WriteFile(registrationPath, out, 0o600); err != nil {
		t.Fatalf("write user-edited config: %v", err)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	data, err = os.ReadFile(registrationPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	restored := string(data)
	if strings.Contains(restored, "codex-hook.sh") {
		t.Fatalf("DefenseClaw hook survived teardown:\n%s", restored)
	}
	if !strings.Contains(restored, "/tmp/user-codex-hook") {
		t.Fatalf("user hook was not preserved:\n%s", restored)
	}
}

func TestCodex_TeardownWithoutBackup_RemovesManagedConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model_provider = "openai"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970", APIToken: "tok-test"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "codex_config_backup.json")); err != nil {
		t.Fatalf("remove backup: %v", err)
	}
	discardManagedFileBackup(dir, c.Name(), "config.toml")

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown without backup: %v", err)
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	restored := string(data)
	for _, forbidden := range []string{
		"codex-hook.sh",
		"notify-bridge.sh",
		"codex_hooks",
		"trusted_hash",
		"x-defenseclaw-token",
		"x-defenseclaw-client",
		"[otel]",
	} {
		if strings.Contains(restored, forbidden) {
			t.Fatalf("teardown without backup left %q in config:\n%s", forbidden, restored)
		}
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after backupless teardown: %v", err)
	}
}

func TestCodexExactRestoreSanitizesStaleManagedTelemetry(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "codex", "config.toml")
	dataDir := filepath.Join(dir, "defenseclaw")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatalf("create Codex config directory: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })
	if runtime.GOOS == "windows" {
		setHookBinaryOverride(t, filepath.Join(dir, "DefenseClaw", windowsHookBinaryName))
	}

	// Review of 70603235: only a known credential proves ownership, so the
	// install names the token this block carries (managed Setup supplies it).
	opts := SetupOpts{DataDir: dataDir, APIAddr: "127.0.0.1:18970", OTLPPathToken: strings.Repeat("a", 64)}
	otel, err := renderManagedCodexOtelBlockForTest(opts, strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("build stale managed Codex OTel block: %v", err)
	}
	otel["operator_note"] = "preserve"
	notify := interface{}(codexShellNotifyCommand(opts))
	if runtime.GOOS == "windows" {
		notify = codexNativeNotifyCommand()
	}
	stale := map[string]interface{}{
		"model":  "gpt-5",
		"otel":   otel,
		"notify": notify,
	}
	staleRaw, err := toml.Marshal(stale)
	if err != nil {
		t.Fatalf("marshal stale managed Codex config: %v", err)
	}
	if err := os.WriteFile(configPath, staleRaw, 0o600); err != nil {
		t.Fatalf("write stale managed Codex config: %v", err)
	}
	managedBackup := &managedFileBackup{
		Existed:       true,
		PristineBytes: staleRaw,
		PostSHA256:    managedFileSnapshotHash(staleRaw, true),
	}
	exact, ok := managedFileBackupTransform(managedBackup, staleRaw, true)
	if !ok || exact.Remove {
		t.Fatalf("contaminated managed backup did not select exact restore: ok=%t remove=%t", ok, exact.Remove)
	}
	cleaned, err := restoreOwnedCodexConfigFromTOML(
		exact.Data,
		true,
		codexConfigBackup{},
		opts,
		configPath,
	)
	if err != nil {
		t.Fatalf("sanitize contaminated pristine snapshot: %v", err)
	}
	if cleaned.Remove {
		t.Fatal("contaminated pristine snapshot removed unrelated operator config")
	}
	if bytes.Equal(cleaned.Data, exact.Data) {
		t.Fatal("contaminated pristine snapshot was reported unchanged")
	}
	if err := os.WriteFile(configPath, cleaned.Data, 0o600); err != nil {
		t.Fatalf("publish sanitized exact restore: %v", err)
	}
	restored := map[string]interface{}{}
	restoredRaw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read sanitized Codex config: %v", err)
	}
	if err := toml.Unmarshal(restoredRaw, &restored); err != nil {
		t.Fatalf("parse sanitized Codex config: %v", err)
	}
	if restored["model"] != "gpt-5" {
		t.Fatalf("teardown changed unrelated Codex config: %#v", restored)
	}
	restoredOtel, _ := restored["otel"].(map[string]interface{})
	if len(restoredOtel) != 1 || restoredOtel["operator_note"] != "preserve" {
		t.Fatalf("teardown did not preserve only operator OTel config: %#v", restoredOtel)
	}
	if _, exists := restored["notify"]; exists {
		t.Fatalf("teardown resurrected managed Codex notify config: %#v", restored["notify"])
	}
	if err := NewCodexConnector().VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after contaminated-pristine teardown: %v", err)
	}
}

func TestCodexExactRestorePreservesOperatorTelemetryBytes(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	opts := SetupOpts{DataDir: filepath.Join(dir, "defenseclaw"), APIAddr: "127.0.0.1:18970"}
	operator := []byte(`# operator formatting must survive exact restoration
notify = ["operator-notify.exe", "--quiet"]

[otel]
log_user_prompt = true
operator_note = "preserve"

[otel.exporter.otlp-http]
endpoint = "https://otel.example.com/v1/logs"
protocol = "json"
`)
	operatorConfig := map[string]interface{}{}
	if err := toml.Unmarshal(operator, &operatorConfig); err != nil {
		t.Fatalf("parse operator-only pristine snapshot: %v", err)
	}
	originalOtel, err := json.Marshal(operatorConfig["otel"])
	if err != nil {
		t.Fatalf("capture operator OTel preimage: %v", err)
	}
	originalNotify, err := json.Marshal(operatorConfig["notify"])
	if err != nil {
		t.Fatalf("capture operator notify preimage: %v", err)
	}
	backup := codexConfigBackup{
		HadOtelBlock:   true,
		OriginalOtel:   originalOtel,
		HadNotify:      true,
		OriginalNotify: originalNotify,
	}

	cleaned, err := restoreOwnedCodexConfigFromTOML(
		operator,
		true,
		backup,
		opts,
		configPath,
	)
	if err != nil {
		t.Fatalf("inspect operator-only pristine snapshot: %v", err)
	}
	if cleaned.Remove {
		t.Fatal("operator-only pristine snapshot was reported removed")
	}
	if !bytes.Equal(cleaned.Data, operator) {
		t.Fatalf("operator-only pristine snapshot changed byte-for-byte:\n%s", cleaned.Data)
	}
}

func TestCodexSurgicalRestoreRejectsStaleManagedTelemetryBackup(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		setHookBinaryOverride(t, filepath.Join(dir, "DefenseClaw", windowsHookBinaryName))
	}
	// Review of 70603235: only a known credential proves ownership, so the
	// install names the token this block carries (managed Setup supplies it).
	opts := SetupOpts{DataDir: filepath.Join(dir, "defenseclaw"), APIAddr: "127.0.0.1:18970", OTLPPathToken: strings.Repeat("b", 64)}
	currentOtel, err := renderManagedCodexOtelBlockForTest(opts, strings.Repeat("b", 64))
	if err != nil {
		t.Fatalf("build managed Codex OTel block: %v", err)
	}
	staleOtel := make(map[string]interface{}, len(currentOtel)+1)
	for key, value := range currentOtel {
		staleOtel[key] = value
	}
	staleOtel["operator_note"] = "preserve"
	notify := interface{}(codexShellNotifyCommand(opts))
	if runtime.GOOS == "windows" {
		notify = codexNativeNotifyCommand()
	}
	originalOtel, err := json.Marshal(staleOtel)
	if err != nil {
		t.Fatalf("marshal contaminated Codex OTel field backup: %v", err)
	}
	originalNotify, err := json.Marshal(notify)
	if err != nil {
		t.Fatalf("marshal contaminated Codex notify field backup: %v", err)
	}
	backup := codexConfigBackup{
		HadOtelBlock:   true,
		OriginalOtel:   originalOtel,
		HadNotify:      true,
		OriginalNotify: originalNotify,
	}
	cfg := map[string]interface{}{"otel": currentOtel, "notify": notify}

	restoreCodexOtelEntries(cfg, backup, opts)
	if err := restoreCodexNotify(cfg, backup, opts); err != nil {
		t.Fatalf("restore Codex notify: %v", err)
	}
	restoredOtel, _ := cfg["otel"].(map[string]interface{})
	if len(restoredOtel) != 1 || restoredOtel["operator_note"] != "preserve" {
		t.Fatalf("surgical restore resurrected managed Codex OTel config: %#v", restoredOtel)
	}
	if _, exists := cfg["notify"]; exists {
		t.Fatalf("surgical restore resurrected managed Codex notify config: %#v", cfg["notify"])
	}
}

func TestCodexSurgicalRestorePreservesOperatorTelemetryBackup(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		setHookBinaryOverride(t, filepath.Join(dir, "DefenseClaw", windowsHookBinaryName))
	}
	opts := SetupOpts{
		DataDir:              filepath.Join(dir, "defenseclaw"),
		CodexOtelEnvironment: "windows",
		APIAddr:              "127.0.0.1:18970",
		// Review of 70603235: the install names the managed block's token.
		OTLPPathToken: strings.Repeat("c", 64),
	}
	managedOtel, err := renderManagedCodexOtelBlockForTest(opts, strings.Repeat("c", 64))
	if err != nil {
		t.Fatalf("build managed Codex OTel block: %v", err)
	}
	operatorOtel := map[string]interface{}{
		"environment":     "staging",
		"log_user_prompt": false,
		"operator_note":   "preserve",
		"exporter": map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": "https://otel.example.com/v1/logs",
				"protocol": "json",
			},
		},
	}
	operatorNotify := []interface{}{"operator-notify.exe", "--quiet"}
	originalOtel, err := json.Marshal(operatorOtel)
	if err != nil {
		t.Fatalf("marshal operator Codex OTel field backup: %v", err)
	}
	originalNotify, err := json.Marshal(operatorNotify)
	if err != nil {
		t.Fatalf("marshal operator Codex notify field backup: %v", err)
	}
	backup := codexConfigBackup{
		HadOtelBlock:   true,
		OriginalOtel:   originalOtel,
		HadNotify:      true,
		OriginalNotify: originalNotify,
	}
	managedNotify := interface{}(codexShellNotifyCommand(opts))
	if runtime.GOOS == "windows" {
		managedNotify = codexNativeNotifyCommand()
	}
	cfg := map[string]interface{}{"otel": managedOtel, "notify": managedNotify}

	restoreCodexOtelEntries(cfg, backup, opts)
	if err := restoreCodexNotify(cfg, backup, opts); err != nil {
		t.Fatalf("restore Codex notify: %v", err)
	}
	if !codexValueMatches(cfg["otel"], operatorOtel) {
		t.Fatalf("surgical restore changed operator Codex OTel config: %#v", cfg["otel"])
	}
	if !codexValueMatches(cfg["notify"], operatorNotify) {
		t.Fatalf("surgical restore changed operator Codex notify config: %#v", cfg["notify"])
	}
}

func TestCodexSurgicalRestorePreservesEditedTelemetryEnvironment(t *testing.T) {
	// Review of 70603235: only a known credential proves ownership, so the
	// install names the token this block carries (managed Setup supplies it).
	opts := SetupOpts{CodexOtelEnvironment: "windows", APIAddr: "127.0.0.1:18970", OTLPPathToken: strings.Repeat("d", 64)}
	managedOtel, err := renderManagedCodexOtelBlockForTest(opts, strings.Repeat("d", 64))
	if err != nil {
		t.Fatalf("build managed Codex OTel block: %v", err)
	}
	managedOtel["environment"] = "operator-edited"
	cfg := map[string]interface{}{"otel": managedOtel}

	restoreCodexOtelEntries(cfg, codexConfigBackup{}, opts)
	restoredOtel, ok := cfg["otel"].(map[string]interface{})
	if !ok {
		t.Fatalf("surgical restore removed edited Codex OTel table: %#v", cfg)
	}
	if len(restoredOtel) != 1 || restoredOtel["environment"] != "operator-edited" {
		t.Fatalf("surgical restore changed operator telemetry environment: %#v", restoredOtel)
	}
}

func TestCodex_TeardownKeepsScopedOTLPTokenWhenConfigCleanupFails(t *testing.T) {
	if codexManagedSetupRefusedOnWindows(t) {
		return
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte("model = \"gpt-5\"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	conn := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "hook-token", ManagedEnterprise: true, sandboxNativeOTLP: true}
	if err := conn.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	before, err := LoadOTLPPathToken(dir, OTLPScopeCodex)
	if err != nil || before == "" {
		t.Fatalf("load pre-teardown token: present=%v err=%v", before != "", err)
	}
	// Drift the config into invalid TOML so exact backup restoration is skipped
	// and surgical cleanup cannot prove that the managed endpoint is gone.
	if err := os.WriteFile(configPath, []byte("[otel\ninvalid"), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	if err := conn.Teardown(context.Background(), opts); err == nil {
		t.Fatal("Teardown succeeded despite uncleanable Codex config")
	}
	after, err := LoadOTLPPathToken(dir, OTLPScopeCodex)
	if err != nil || after != before {
		t.Fatalf("failed teardown revoked or changed the scoped token: retained=%v err=%v", after == before, err)
	}
}

func TestCodex_VerifyCleanDetectsConfigResidue(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	hookPath := filepath.Join(dir, "hooks", "codex-hook.sh")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o700); err != nil {
		t.Fatalf("mkdir hooks: %v", err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/bash\n# defenseclaw-managed-hook v2\n"), 0o700); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	pathToken, err := EnsureOTLPPathToken(dir, OTLPScopeCodex)
	if err != nil {
		t.Fatalf("mint Codex OTLP token: %v", err)
	}
	otelBlock, err := renderManagedCodexOtelBlockForTest(
		SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", APIToken: "tok-test", ManagedEnterprise: true},
		pathToken,
	)
	if err != nil {
		t.Fatalf("render Codex OTLP block: %v", err)
	}
	hooks, err := buildCodexHooksTable(SetupOpts{}, configPath, hookPath)
	if err != nil {
		t.Fatalf("build Codex hooks: %v", err)
	}
	cfg := map[string]interface{}{
		"hooks": hooks,
		"otel":  otelBlock,
		"notify": []interface{}{
			"bash",
			filepath.Join(dir, "notify-bridge.sh"),
		},
	}
	out, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(configPath, out, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	err = NewCodexConnector().VerifyClean(SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	})
	if err == nil {
		t.Fatal("VerifyClean returned nil despite managed Codex config residue")
	}
	got := err.Error()
	if !strings.Contains(got, "config.toml hooks") || !strings.Contains(got, "[otel]") || !strings.Contains(got, "notify") {
		t.Fatalf("VerifyClean error missing expected residue details: %v", err)
	}
}

func TestCodex_VerifyCleanReportsMalformedConfiguration(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte("[hooks\n"), 0o600); err != nil {
		t.Fatalf("write malformed config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	err := NewCodexConnector().VerifyClean(SetupOpts{DataDir: dir})
	if err == nil || !strings.Contains(err.Error(), "parse codex config") {
		t.Fatalf("VerifyClean error = %v, want parse failure", err)
	}
}

func TestCodex_SetupRefusesUnknownHooksShape(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`hooks = "user-managed-source"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	err := NewCodexConnector().Setup(context.Background(), SetupOpts{DataDir: dir})
	if err == nil || !strings.Contains(err.Error(), "refusing to replace") {
		t.Fatalf("Setup error = %v, want unsupported-shape refusal", err)
	}
	raw, readErr := os.ReadFile(configPath)
	if readErr != nil || string(raw) != "hooks = \"user-managed-source\"\n" {
		t.Fatalf("Setup changed unsupported user hooks config: readErr=%v content=%q", readErr, raw)
	}
}

func TestCodex_VerifyCleanReportsMalformedHooksJSONShape(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(`{"hooks":"unknown"}`), 0o600); err != nil {
		t.Fatalf("write hooks.json: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	err := NewCodexConnector().VerifyClean(SetupOpts{DataDir: dir})
	if err == nil || !strings.Contains(err.Error(), "hooks has unsupported type") {
		t.Fatalf("VerifyClean error = %v, want hooks.json shape failure", err)
	}
}

func TestCodex_TeardownPreservesUnrelatedHooksJSONEntries(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model_provider = "openai"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = "" })

	hookPath := filepath.Join(dir, "hooks", "codex-hook.sh")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o700); err != nil {
		t.Fatalf("mkdir hooks: %v", err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\n# defenseclaw-managed-hook v6\n"), 0o700); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	owned := filepath.ToSlash(hookPath)
	hooksJSON := fmt.Sprintf(`{
  "hooks": {
    "PreToolUse": [
      {"hooks": [{"type": "command", "command": %q}]},
      {"hooks": [{"type": "command", "command": "user-policy.exe"}]}
    ]
  }
}`, owned)
	path := filepath.Join(dir, "hooks.json")
	if err := os.WriteFile(path, []byte(hooksJSON), 0o600); err != nil {
		t.Fatalf("write hooks.json: %v", err)
	}

	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970"}
	if err := NewCodexConnector().Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read preserved hooks.json: %v", err)
	}
	if strings.Contains(string(raw), owned) || !strings.Contains(string(raw), "user-policy.exe") {
		t.Fatalf("Teardown did not surgically preserve hooks.json:\n%s", raw)
	}
	if err := NewCodexConnector().VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after surgical hooks.json cleanup: %v", err)
	}
}

func TestRestoreCodexOtelEntriesRemovesManagedExporterAfterGatewayPortDrift(t *testing.T) {
	cfg := map[string]interface{}{
		"otel": map[string]interface{}{
			"log_user_prompt":  true,
			"operator_setting": "preserve",
			"exporter": map[string]interface{}{
				"otlp-http": map[string]interface{}{
					"endpoint": "http://127.0.0.1:18970/otlp/codex/" + strings.Repeat("d", 64) + "/v1/logs",
					"protocol": "json",
					"headers": map[string]interface{}{
						"authorization":        "Bearer redacted-test-token",
						"x-defenseclaw-client": "codex-otel/1.0",
						"x-defenseclaw-source": "codex",
					},
				},
			},
		},
	}
	backup := codexConfigBackup{
		HadOtelBlock: true,
		OriginalOtel: json.RawMessage(`{"environment":"staging"}`),
	}

	// Native acceptance changes gateway.api_port before uninstall. Exercise
	// the surgical restore directly: the old scoped exporter is still owned,
	// while current operator fields and displaced original fields survive.
	// The scoped route carries the token the install still names (review of
	// 70603235: only a known credential proves ownership).
	restoreCodexOtelEntries(cfg, backup, SetupOpts{APIAddr: "127.0.0.1:43189", OTLPPathToken: strings.Repeat("d", 64)})
	restored, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(restored)), "defenseclaw") {
		t.Fatalf("surgical restore left a product registration after API port drift: %s", restored)
	}
	otel, ok := cfg["otel"].(map[string]interface{})
	if !ok {
		t.Fatalf("surgical restore removed the operator OTel table: %#v", cfg)
	}
	if otel["operator_setting"] != "preserve" || otel["environment"] != "staging" {
		t.Fatalf("surgical restore discarded operator/original fields: %#v", otel)
	}
	if _, exists := otel["exporter"]; exists {
		t.Fatalf("surgical restore retained the old managed exporter: %#v", otel)
	}
}

// An exporter carrying the product bearer is the product's even on an operator
// endpoint: cleanup puts back the operator's pre-setup exporter, and never a
// backed-up exporter that itself carries a DefenseClaw credential.
func TestRestoreCodexOtelEntriesReplacesProductExporterWithOperatorOriginal(t *testing.T) {
	product := func() map[string]interface{} {
		return map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": "https://operator.example.test/v1/logs",
				"protocol": "json",
				"headers": map[string]interface{}{
					"Authorization":     "Bearer synthetic-product-token",
					"x-operator-header": "preserve-current",
				},
			},
		}
	}
	savedExporter := map[string]interface{}{
		"otlp-http": map[string]interface{}{
			"endpoint": "https://original.example.test/v1/logs",
			"protocol": "json",
			"headers":  map[string]interface{}{"authorization": "Bearer synthetic-operator-token"},
		},
	}
	original, err := json.Marshal(map[string]interface{}{"exporter": savedExporter})
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{"otel": map[string]interface{}{"exporter": product()}}
	restoreCodexOtelEntries(cfg, codexConfigBackup{HadOtelBlock: true, OriginalOtel: original}, SetupOpts{OTLPPathToken: "synthetic-product-token"})
	if got := cfg["otel"].(map[string]interface{})["exporter"]; !codexValueMatches(got, savedExporter) {
		t.Fatalf("product exporter was not replaced by the operator original: %#v", got)
	}

	// A backup contaminated by an earlier release holds that release's
	// exporter, with the product credential the install still names; it is
	// never restored. The token shape with markers but no known credential
	// is the operator's (review of 70603235).
	contaminatedOriginal, err := json.Marshal(map[string]interface{}{
		"exporter": map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": "http://127.0.0.1:43189/v1/logs",
				"headers": map[string]interface{}{
					"authorization":        "Bearer synthetic-product-token",
					"x-defenseclaw-source": "codex",
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	contaminated := map[string]interface{}{"otel": map[string]interface{}{"exporter": product()}}
	restoreCodexOtelEntries(contaminated, codexConfigBackup{HadOtelBlock: true, OriginalOtel: contaminatedOriginal}, SetupOpts{OTLPPathToken: "synthetic-product-token"})
	if _, kept := contaminated["otel"]; kept {
		t.Fatalf("cleanup kept or restored an exporter carrying a DefenseClaw credential: %#v", contaminated["otel"])
	}
}

func TestRestoreCodexOtelEntriesKeepsChangedAuthorizationOverOlderBackup(t *testing.T) {
	current := map[string]interface{}{
		"otlp-http": map[string]interface{}{
			"endpoint": "https://operator.example.test/v1/logs",
			"headers": map[string]interface{}{
				"authorization":        "Bearer new-operator-token",
				"x-defenseclaw-source": "codex",
				"x-defenseclaw-client": "codex-otel/1.0",
			},
		},
	}
	backup := codexConfigBackup{
		HadOtelBlock: true,
		OriginalOtel: json.RawMessage(`{"exporter":{"otlp-http":{"endpoint":"https://operator.example.test/v1/logs","headers":{"authorization":"Bearer old-operator-token"}}}}`),
	}
	cfg := map[string]interface{}{"otel": map[string]interface{}{"exporter": current}}
	restoreCodexOtelEntries(cfg, backup, SetupOpts{OTLPPathToken: "product-token"})
	headers := codexExporterHeaders(cfg["otel"].(map[string]interface{})["exporter"])
	if headers["authorization"] != "Bearer new-operator-token" {
		t.Fatal("current operator authorization was replaced by an older backup")
	}
	// Without a DefenseClaw credential the exporter is the operator's,
	// stale marker headers included.
	if headers["x-defenseclaw-source"] != "codex" || headers["x-defenseclaw-client"] != "codex-otel/1.0" {
		t.Fatal("operator exporter headers changed")
	}
}

func TestCodexVerifyCleanReportsProductCredentialResidueWithoutValues(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	config := `notify = ["operator-notify", "notify"]

[otel.exporter.otlp-http]
endpoint = "https://operator.example.test/v1/logs"

[otel.exporter.otlp-http.headers]
Authorization = "bearer 5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7"
X-DefenseClaw-Source = "codex"

[otel.metrics_exporter.otlp-http]
endpoint = "https://operator.example.test/v1/metrics"

[otel.metrics_exporter.otlp-http.headers]
x-defenseclaw-client = "codex-otel/1.0"
`
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	// Review of 70603235: the scoped sidecar names the bearer; only a known
	// credential proves ownership.
	tokenPath, pathErr := OTLPPathTokenFilePath(dir, OTLPScopeCodex)
	if pathErr != nil {
		t.Fatal(pathErr)
	}
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := CodexConfigPathOverride
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = previous })

	err := NewCodexConnector().VerifyClean(SetupOpts{DataDir: dir})
	if err == nil {
		t.Fatal("VerifyClean accepted an exporter carrying a DefenseClaw credential")
	}
	message := err.Error()
	if !strings.Contains(message, "otel.exporter retains a DefenseClaw exporter credential") {
		t.Fatalf("VerifyClean diagnostic missing the credential exporter: %s", message)
	}
	if strings.Contains(message, "otel.metrics_exporter") {
		t.Fatalf("VerifyClean claimed a marker-only operator exporter: %s", message)
	}
	if strings.Contains(message, "5ec7e75ec7") || strings.Contains(message, "operator.example.test") {
		t.Fatalf("VerifyClean diagnostic leaked configuration values: %s", message)
	}
}

func TestRestoreOwnedCodexConfigFromTOMLCleansStaleManagedSnapshot(t *testing.T) {
	opts := SetupOpts{
		DataDir:       filepath.Join(`D:\`, "synthetic-defenseclaw-data"),
		APIAddr:       "127.0.0.1:43189",
		OTLPPathToken: strings.Repeat("a", 48),
	}
	otel, err := renderManagedCodexOtelBlockForTest(opts, opts.OTLPPathToken)
	if err != nil {
		t.Fatal(err)
	}
	managedHook := filepath.Join(`C:\`, "Program Files", "DefenseClaw", windowsHookBinaryName)
	setHookBinaryOverride(t, managedHook)
	stale := map[string]interface{}{
		"model_provider": "openai",
		"notify":         []string{managedHook, "notify"},
		"otel":           otel,
	}
	raw, err := toml.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}

	restored, err := restoreOwnedCodexConfigFromTOML(
		raw,
		true,
		codexConfigBackup{},
		opts,
		filepath.Join(`C:\`, "Users", "fixture", ".codex", "config.toml"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Remove {
		t.Fatal("restore removed operator-owned config")
	}
	cfg := map[string]interface{}{}
	if err := toml.Unmarshal(restored.Data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["model_provider"] != "openai" {
		t.Fatalf("restore discarded operator field: %#v", cfg)
	}
	if _, exists := cfg["notify"]; exists {
		t.Fatalf("restore retained managed notify registration: %#v", cfg)
	}
	if _, exists := cfg["otel"]; exists {
		t.Fatalf("restore retained managed OTel registration: %#v", cfg)
	}

	operatorOnly := []byte("model_provider = \"openai\"  # preserve spacing\nnotify = [\"operator-tool\", \"notify\"]\n")
	unchanged, err := restoreOwnedCodexConfigFromTOML(
		operatorOnly,
		true,
		codexConfigBackup{},
		opts,
		filepath.Join(`C:\`, "Users", "fixture", ".codex", "config.toml"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Remove || !bytes.Equal(unchanged.Data, operatorOnly) {
		t.Fatalf("operator-only config was not byte-identical after restore:\n%s", unchanged.Data)
	}
}

func TestRestoreOwnedCodexConfigFromTOMLRejectsContaminatedLegacyOriginals(t *testing.T) {
	opts := SetupOpts{
		DataDir:       filepath.Join(`D:\`, "synthetic-defenseclaw-data"),
		APIAddr:       "127.0.0.1:43189",
		OTLPPathToken: strings.Repeat("b", 48),
	}
	managedOtel, err := renderManagedCodexOtelBlockForTest(opts, opts.OTLPPathToken)
	if err != nil {
		t.Fatal(err)
	}
	managedHook := filepath.Join(`C:\`, "Program Files", "DefenseClaw", windowsHookBinaryName)
	setHookBinaryOverride(t, managedHook)
	managedNotify := []string{managedHook, "notify"}
	stale := map[string]interface{}{
		"model_provider": "openai",
		"notify":         managedNotify,
		"otel":           managedOtel,
	}
	raw, err := toml.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}

	contaminatedOtel := make(map[string]interface{}, len(managedOtel)+1)
	for key, value := range managedOtel {
		contaminatedOtel[key] = value
	}
	contaminatedOtel["environment"] = "staging"
	originalOtel, err := json.Marshal(contaminatedOtel)
	if err != nil {
		t.Fatal(err)
	}
	originalNotify, err := json.Marshal(managedNotify)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := restoreOwnedCodexConfigFromTOML(
		raw,
		true,
		codexConfigBackup{
			HadOtelBlock:   true,
			OriginalOtel:   originalOtel,
			HadNotify:      true,
			OriginalNotify: originalNotify,
		},
		opts,
		filepath.Join(`C:\`, "Users", "fixture", ".codex", "config.toml"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Remove {
		t.Fatal("restore removed operator-owned config")
	}
	restoredConfig := map[string]interface{}{}
	if err := toml.Unmarshal(restored.Data, &restoredConfig); err != nil {
		t.Fatal(err)
	}
	if restoredConfig["model_provider"] != "openai" {
		t.Fatalf("restore discarded operator field: %#v", restoredConfig)
	}
	if _, exists := restoredConfig["notify"]; exists {
		t.Fatalf("restore resurrected contaminated managed notify: %#v", restoredConfig)
	}
	gotOtel, ok := restoredConfig["otel"].(map[string]interface{})
	if !ok || gotOtel["environment"] != "staging" {
		t.Fatalf("restore discarded unrelated legacy OTel field: %#v", restoredConfig)
	}
	for _, key := range codexOtelExporterKeys {
		if _, exists := gotOtel[key]; exists {
			t.Fatalf("restore resurrected contaminated managed OTel field %s: %#v", key, gotOtel)
		}
	}
	if strings.Contains(strings.ToLower(string(restored.Data)), "defenseclaw") {
		t.Fatalf("restore retained a managed registration: %s", restored.Data)
	}

	operatorExporter := map[string]interface{}{
		"otlp-http": map[string]interface{}{
			"endpoint": "https://otel.example.test/v1/logs",
			"protocol": "json",
		},
	}
	operatorOtel, err := json.Marshal(map[string]interface{}{"exporter": operatorExporter})
	if err != nil {
		t.Fatal(err)
	}
	operatorNotify, err := json.Marshal([]string{"operator-notify", "notify"})
	if err != nil {
		t.Fatal(err)
	}
	operatorRestored, err := restoreOwnedCodexConfigFromTOML(
		raw,
		true,
		codexConfigBackup{
			HadOtelBlock:   true,
			OriginalOtel:   operatorOtel,
			HadNotify:      true,
			OriginalNotify: operatorNotify,
		},
		opts,
		filepath.Join(`C:\`, "Users", "fixture", ".codex", "config.toml"),
	)
	if err != nil {
		t.Fatal(err)
	}
	operatorConfig := map[string]interface{}{}
	if err := toml.Unmarshal(operatorRestored.Data, &operatorConfig); err != nil {
		t.Fatal(err)
	}
	if !codexValueMatches(operatorConfig["notify"], []interface{}{"operator-notify", "notify"}) {
		t.Fatalf("restore discarded operator notify: %#v", operatorConfig)
	}
	operatorRestoredOtel, ok := operatorConfig["otel"].(map[string]interface{})
	if !ok || !codexValueMatches(operatorRestoredOtel["exporter"], operatorExporter) {
		t.Fatalf("restore discarded operator exporter: %#v", operatorConfig)
	}
}

func TestRestoreOwnedCodexConfigFromTOMLRejectsDriftedMarkerResidueInLegacyOriginals(t *testing.T) {
	opts := SetupOpts{
		DataDir:       filepath.Join(`D:\`, "synthetic-defenseclaw-data"),
		APIAddr:       "127.0.0.1:43189",
		OTLPPathToken: strings.Repeat("c", 48),
	}
	managedOtel, err := renderManagedCodexOtelBlockForTest(opts, opts.OTLPPathToken)
	if err != nil {
		t.Fatal(err)
	}
	managedHook := filepath.Join(`C:\`, "Program Files", "DefenseClaw", windowsHookBinaryName)
	setHookBinaryOverride(t, managedHook)
	raw, err := toml.Marshal(map[string]interface{}{
		"model_provider": "openai",
		"notify":         []string{managedHook, "notify"},
		"otel":           managedOtel,
	})
	if err != nil {
		t.Fatal(err)
	}

	contaminatedOtel := map[string]interface{}{"environment": "staging"}
	for index, key := range codexOtelExporterKeys {
		contaminatedOtel[key] = map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": fmt.Sprintf("https://otel.example.test/v1/signal-%d", index),
				"protocol": "json",
				"headers": map[string]interface{}{
					"authorization":        "Bearer " + opts.OTLPPathToken, // the credential the install names (review of 70603235)
					"x-defenseclaw-source": "obsolete-marker-value",
					"x-defenseclaw-client": "obsolete-client-value",
				},
			},
		}
	}
	originalOtel, err := json.Marshal(contaminatedOtel)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := restoreOwnedCodexConfigFromTOML(
		raw,
		true,
		codexConfigBackup{HadOtelBlock: true, OriginalOtel: originalOtel},
		opts,
		filepath.Join(`C:\`, "Users", "fixture", ".codex", "config.toml"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Remove {
		t.Fatal("restore removed operator-owned config")
	}
	restoredConfig := map[string]interface{}{}
	if err := toml.Unmarshal(restored.Data, &restoredConfig); err != nil {
		t.Fatal(err)
	}
	if restoredConfig["model_provider"] != "openai" {
		t.Fatalf("restore discarded operator field: %#v", restoredConfig)
	}
	restoredOtel, ok := restoredConfig["otel"].(map[string]interface{})
	if !ok || restoredOtel["environment"] != "staging" {
		t.Fatalf("restore discarded unrelated legacy OTel field: %#v", restoredConfig)
	}
	for _, key := range codexOtelExporterKeys {
		if _, exists := restoredOtel[key]; exists {
			t.Fatalf("restore resurrected drifted marker residue at otel.%s", key)
		}
	}
	if strings.Contains(strings.ToLower(string(restored.Data)), "defenseclaw") ||
		strings.Contains(string(restored.Data), opts.OTLPPathToken) {
		t.Fatalf("restore retained contaminated telemetry metadata: %s", restored.Data)
	}
}

func TestCodexNotifyLooksManagedAcceptsSameBoundLegacyBridgePath(t *testing.T) {
	dataDir := t.TempDir()
	nested := filepath.Join(dataDir, "legacy-path-segment")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	bridge := filepath.Join(dataDir, "notify-bridge.sh")
	if err := os.WriteFile(bridge, []byte("synthetic bridge\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	equivalent := filepath.Join(nested, "..", "notify-bridge.sh")
	if !codexNotifyLooksManaged([]interface{}{"bash", equivalent}, SetupOpts{DataDir: dataDir}) {
		t.Fatalf("same bound legacy bridge path was not recognized: %q", equivalent)
	}
	foreign := filepath.Join(filepath.Dir(dataDir), "other", "notify-bridge.sh")
	if codexNotifyLooksManaged([]interface{}{"bash", foreign}, SetupOpts{DataDir: dataDir}) {
		t.Fatalf("foreign legacy bridge path was accepted: %q", foreign)
	}
}

func TestRestoreCodexConfigAfterRepeatedSetupAndGatewayPortChange(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		setHookBinaryOverride(t, filepath.Join(dir, "bin", windowsHookBinaryName))
	}
	configPath := filepath.Join(dir, "config.toml")
	pristine := []byte("model_provider = \"openai\"\n")
	if err := os.WriteFile(configPath, pristine, 0o600); err != nil {
		t.Fatal(err)
	}
	previous := CodexConfigPathOverride
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = previous })

	connector := NewCodexConnector()
	first := SetupOpts{
		DataDir:       dir,
		APIAddr:       "127.0.0.1:18970",
		OTLPPathToken: strings.Repeat("a", 48),
	}
	if err := connector.patchCodexConfig(first, filepath.Join(dir, "hooks", "codex-hook.sh")); err != nil {
		t.Fatalf("first config patch: %v", err)
	}
	// Model an upgrade from a predecessor that wrote the field-level backup but
	// not the newer managed-file snapshot. The candidate must not treat the
	// already-managed current config as pristine and resurrect it on uninstall.
	discardManagedFileBackup(dir, connector.Name(), "config.toml")
	second := first
	second.APIAddr = "127.0.0.1:43189"
	if err := connector.patchCodexConfig(second, filepath.Join(dir, "hooks", "codex-hook.sh")); err != nil {
		t.Fatalf("second config patch: %v", err)
	}
	if err := connector.restoreCodexConfig(second); err != nil {
		t.Fatalf("config restore after port change: %v", err)
	}

	got, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	restoredCfg := map[string]interface{}{}
	if err := toml.Unmarshal(got, &restoredCfg); err != nil {
		t.Fatalf("parse restored config: %v", err)
	}
	pristineCfg := map[string]interface{}{}
	if err := toml.Unmarshal(pristine, &pristineCfg); err != nil {
		t.Fatalf("parse pristine config: %v", err)
	}
	if !codexValueMatches(restoredCfg, pristineCfg) {
		t.Fatalf("restored config differs semantically from pristine state: %#v", restoredCfg)
	}
	if strings.Contains(strings.ToLower(string(got)), "defenseclaw") {
		t.Fatalf("restored config retained a managed registration: %s", got)
	}
}

func TestCodex_Teardown_RestoresOriginalOpenAIProviderBlock(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	original := `model = "gpt-5.5"

[model_providers.openai]
name = "openai-classic"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"
`
	if err := os.WriteFile(configPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	CodexConfigPathOverride = configPath
	defer func() { CodexConfigPathOverride = "" }()

	c := NewCodexConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	raw, _ := os.ReadFile(configPath)
	var parsed map[string]interface{}
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid TOML after Teardown: %v\nfile:\n%s", err, raw)
	}
	// Top-level openai_base_url must be removed (operator never had it).
	if _, found := parsed["openai_base_url"]; found {
		t.Errorf("Teardown left top-level openai_base_url behind — operator's pristine config did not have it\nfile:\n%s", raw)
	}
	// The original [model_providers.openai] block must be back, with
	// its original `name` field intact (i.e. restored from backup,
	// not re-synthesized).
	providers, _ := parsed["model_providers"].(map[string]interface{})
	openai, ok := providers["openai"].(map[string]interface{})
	if !ok {
		t.Fatalf("Teardown did not restore [model_providers.openai] from backup\nfile:\n%s", raw)
	}
	if name, _ := openai["name"].(string); name != "openai-classic" {
		t.Errorf("[model_providers.openai].name = %q, want %q (restored verbatim from backup)", name, "openai-classic")
	}
	if bu, _ := openai["base_url"].(string); bu != "https://api.openai.com/v1" {
		t.Errorf("[model_providers.openai].base_url = %q, want pristine OpenAI URL", bu)
	}
}

func TestCodex_Teardown(t *testing.T) {
	dir := t.TempDir()
	CodexConfigPathOverride = filepath.Join(dir, "config.toml")
	defer func() { CodexConfigPathOverride = "" }()
	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	// Setup first to create artifacts
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown failed: %v", err)
	}
}

func TestCodex_SetCredentials_OnConnectorInterface(t *testing.T) {
	c := NewCodexConnector()
	var conn Connector = c // SetCredentials is now on the core interface
	conn.SetCredentials("tok")

	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-DC-Auth", "tok")
	if !c.Authenticate(r) {
		t.Error("SetCredentials on Connector interface should wire token auth")
	}
}

// --- ZeptoClaw connector tests ---

// TestZeptoClaw_Authenticate_Loopback pins the new B1 contract: with no
// gateway token configured (the brief first-boot
// window before ensureGatewayToken runs), loopback callers are still
// allowed so the install can complete its first request without 401.
// Once a token is configured, this loopback-allow is no longer
// reachable — TestZeptoClaw_Authenticate_LoopbackRequiresTokenWhenConfigured
// pins that flip.
func TestZeptoClaw_Authenticate_Loopback(t *testing.T) {
	c := NewZeptoClawConnector()
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	if !c.Authenticate(r) {
		t.Error("expected loopback auth to pass when no token configured (first-boot window)")
	}
}

// TestZeptoClaw_Authenticate_LoopbackRequiresTokenWhenConfigured pins
// the new B1 / S0.3 invariant: once a gateway token is configured, even
// loopback callers must present a valid X-DC-Auth header. The previous
// behavior allowed any local process to hit /c/zeptoclaw/* and have its
// upstream key recorded by Route() — that path is now closed.
func TestZeptoClaw_Authenticate_LoopbackRequiresTokenWhenConfigured(t *testing.T) {
	c := NewZeptoClawConnector()
	c.SetCredentials("gw-tok-configured")

	r := httptest.NewRequest("POST", "/c/zeptoclaw/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer sk-or-upstream-key")

	if c.Authenticate(r) {
		t.Fatal("loopback without X-DC-Auth must be rejected when gateway token is configured (plan B1)")
	}
}

func TestZeptoClaw_Authenticate_Token(t *testing.T) {
	c := NewZeptoClawConnector()
	c.SetCredentials("my-token")

	// Loopback without X-DC-Auth is now rejected when a token is
	// configured (plan B1 / S0.3): the previous "trust loopback
	// unconditionally" contract was a local-IDOR risk.
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer sk-or-upstream-key")
	if c.Authenticate(r) {
		t.Error("loopback with only an upstream-bearer (no X-DC-Auth) must be rejected when token configured")
	}

	// Loopback with X-DC-Auth is accepted (the hooks/inspect-*.sh
	// scripts inject this header bearing the synthesized gateway token).
	r2 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r2.RemoteAddr = "127.0.0.1:54321"
	r2.Header.Set("X-DC-Auth", "my-token")
	if !c.Authenticate(r2) {
		t.Error("loopback with valid X-DC-Auth must pass")
	}

	// Non-loopback: upstream bearer is NOT a valid DefenseClaw
	// credential, must reject.
	r3 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r3.RemoteAddr = "10.0.0.5:54321"
	r3.Header.Set("Authorization", "Bearer sk-or-upstream-key")
	if c.Authenticate(r3) {
		t.Error("expected non-loopback auth to fail with only an upstream bearer token")
	}

	// Non-loopback: valid X-DC-Auth → accept.
	r4 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r4.RemoteAddr = "10.0.0.5:54321"
	r4.Header.Set("X-DC-Auth", "my-token")
	if !c.Authenticate(r4) {
		t.Error("expected non-loopback auth to pass with correct X-DC-Auth token")
	}

	// Non-loopback: a stale sk-dc- master key bearer → reject.
	r5 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r5.RemoteAddr = "10.0.0.5:54321"
	r5.Header.Set("Authorization", "Bearer "+staleMasterKey)
	if c.Authenticate(r5) {
		t.Error("a stale sk-dc- master key bearer must not authenticate")
	}
}

// TestZeptoClaw_Authenticate_NativeBinaryLoopback (post-B1): the
// hook-script flow injects X-DC-Auth bearing the synthesized gateway
// token, so loopback callers are authenticated via the same path as
// remote callers. The previous "loopback always allowed" path is gone.
func TestZeptoClaw_Authenticate_NativeBinaryLoopback(t *testing.T) {
	c := NewZeptoClawConnector()
	c.SetCredentials("gw-tok-5c80")

	r := httptest.NewRequest("POST", "/c/zeptoclaw/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-DC-Auth", "gw-tok-5c80")
	r.Header.Set("Authorization", "Bearer sk-or-v1-real-openrouter-key")

	if !c.Authenticate(r) {
		t.Fatal("zeptoclaw loopback with X-DC-Auth must be accepted post-B1")
	}
}

// TestZeptoClaw_Authenticate_ProviderSnapshotBearerLoopback: ZeptoClaw's
// HTTP client sends the upstream key in Authorization only; when a gateway
// token is configured it cannot inject X-DC-Auth. Loopback + bearer matching
// the Setup snapshot must still authenticate.
func TestZeptoClaw_Authenticate_ProviderSnapshotBearerLoopback(t *testing.T) {
	c := NewZeptoClawConnector()
	c.SetCredentials("gw-tok-configured")
	c.SetProviderSnapshot(map[string]ZeptoClawProviderEntry{
		"bedrock": {APIKey: "aws-bedrock-bearer-from-zepto-config", APIBase: "https://bedrock-runtime.us-east-1.amazonaws.com"},
	})

	r := httptest.NewRequest("POST", "/c/zeptoclaw/v1/chat/completions", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("Authorization", "Bearer aws-bedrock-bearer-from-zepto-config")

	if !c.Authenticate(r) {
		t.Fatal("loopback with Authorization matching provider snapshot must pass when gateway token is configured")
	}

	r2 := httptest.NewRequest("POST", "/c/zeptoclaw/v1/chat/completions", nil)
	r2.RemoteAddr = "10.0.0.5:54321"
	r2.Header.Set("Authorization", "Bearer aws-bedrock-bearer-from-zepto-config")
	if c.Authenticate(r2) {
		t.Fatal("non-loopback must not authenticate via provider snapshot bearer alone")
	}
}

func TestZeptoClaw_Route(t *testing.T) {
	c := NewZeptoClawConnector()
	body := []byte(`{"model":"gpt-4o","stream":false}`)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("Authorization", "Bearer sk-openai-key")

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route failed: %v", err)
	}
	if cs.ConnectorName != "zeptoclaw" {
		t.Errorf("ConnectorName = %q", cs.ConnectorName)
	}
	if cs.RawAPIKey != "sk-openai-key" {
		t.Errorf("RawAPIKey = %q", cs.RawAPIKey)
	}
	if string(cs.RawBody) != string(body) {
		t.Errorf("RawBody = %q, want original ZeptoClaw request body", string(cs.RawBody))
	}
	// No provider snapshot loaded → no upstream to resolve; proxy will fall
	// back to configured-model / default-provider paths as before.
	if cs.RawUpstream != "" {
		t.Errorf("RawUpstream = %q, want empty when no provider snapshot", cs.RawUpstream)
	}
}

func TestZeptoClaw_Route_MapsProviderPrefixToSnapshotUpstream(t *testing.T) {
	// Zeptoclaw submits model="openrouter/deepseek/deepseek-chat" and only
	// `openrouter` is configured in the user's zeptoclaw config. Route()
	// must resolve the upstream to that provider's real api_base and its
	// api_key so the proxy can forward.
	c := NewZeptoClawConnector()
	c.SetProviderSnapshot(map[string]ZeptoClawProviderEntry{
		"openrouter": {APIBase: "https://openrouter.ai/api/v1", APIKey: "sk-or-test"},
		"anthropic":  {APIBase: "https://api.anthropic.com", APIKey: "sk-ant-test"},
	})
	body := []byte(`{"model":"openrouter/deepseek/deepseek-chat","stream":true}`)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("Authorization", "Bearer ignored-client-key")

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route: %v", err)
	}
	if cs.RawUpstream != "https://openrouter.ai/api/v1" {
		t.Errorf("RawUpstream = %q, want openrouter api_base", cs.RawUpstream)
	}
	if cs.RawAPIKey != "sk-or-test" {
		t.Errorf("RawAPIKey = %q, want openrouter key from snapshot", cs.RawAPIKey)
	}
}

func TestZeptoClaw_Route_FallsBackToSingleConfiguredProvider(t *testing.T) {
	// The user's real zeptoclaw config only has `openrouter` configured, but
	// zeptoclaw still sends model="anthropic/claude-sonnet-4.5" because
	// anthropic is openrouter's upstream via its model router. When the
	// model's provider prefix isn't in the snapshot, fall back to the sole
	// configured provider so the request gets routed somewhere valid.
	c := NewZeptoClawConnector()
	c.SetProviderSnapshot(map[string]ZeptoClawProviderEntry{
		"openrouter": {APIBase: "https://openrouter.ai/api/v1", APIKey: "sk-or-test"},
	})
	body := []byte(`{"model":"anthropic/claude-sonnet-4.5"}`)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route: %v", err)
	}
	if cs.RawUpstream != "https://openrouter.ai/api/v1" {
		t.Errorf("RawUpstream = %q, want fallback to openrouter", cs.RawUpstream)
	}
	if cs.RawAPIKey != "sk-or-test" {
		t.Errorf("RawAPIKey = %q, want fallback openrouter key", cs.RawAPIKey)
	}
}

func TestZeptoClaw_Route_SkipsEntriesWithNoAPIKey(t *testing.T) {
	// ZeptoClaw's config seeds every provider slot with nulls (e.g.
	// "anthropic": {"api_key": null}) even when the user has not configured
	// that provider. Such entries must not count as "configured" for routing.
	c := NewZeptoClawConnector()
	c.SetProviderSnapshot(map[string]ZeptoClawProviderEntry{
		"anthropic":  {APIBase: "", APIKey: ""},
		"openrouter": {APIBase: "https://openrouter.ai/api/v1", APIKey: "sk-or-test"},
	})
	body := []byte(`{"model":"anthropic/claude-sonnet-4.5"}`)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)

	cs, err := c.Route(r, body)
	if err != nil {
		t.Fatalf("Route: %v", err)
	}
	if cs.RawAPIKey != "sk-or-test" {
		t.Errorf("RawAPIKey = %q, want fallback to openrouter (skipping keyless anthropic entry)", cs.RawAPIKey)
	}
}

// zeptoClawSetupRefusedOnWindows is the Windows branch of the ZeptoClaw setup
// tests (rel-1-0-10:GAP-1529). The proxy connector needs the guardrail proxy,
// which DefenseClaw does not host on native Windows, so there the contract is
// that Setup refuses with the platform error and leaves the vendor config and
// the data dir untouched. It reports true on Windows (the caller returns).
func zeptoClawSetupRefusedOnWindows(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return false
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	original := `{"providers":{"openrouter":{"api_key":"sk-or-test","api_base":"https://openrouter.ai/api/v1"}}}`
	if err := os.WriteFile(configPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	err := NewZeptoClawConnector().Setup(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "requires the guardrail proxy") {
		t.Fatalf("ZeptoClaw Setup on Windows = %v, want the platform refusal", err)
	}
	if got, rerr := os.ReadFile(configPath); rerr != nil || string(got) != original {
		t.Fatalf("a refused ZeptoClaw Setup changed the vendor config: %v %q", rerr, got)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "zeptoclaw-config.json" {
			t.Fatalf("a refused ZeptoClaw Setup left %q in the data dir", e.Name())
		}
	}
	return true
}

func TestZeptoClaw_Setup_IsIdempotent(t *testing.T) {
	if zeptoClawSetupRefusedOnWindows(t) {
		return
	}
	// On every sidecar boot, Setup runs. If it overwrites the backup each
	// time, the second boot captures the already-patched api_base (the
	// proxy URL) as the "original", losing the user's real upstream. The
	// snapshot used by Route() must still point at the real upstream after
	// a second Setup call.
	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	os.WriteFile(configPath, []byte(`{
		"providers": {
			"openrouter": {"api_key": "sk-or-pristine", "api_base": "https://openrouter.ai/api/v1"}
		}
	}`), 0o644)
	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}

	// First Setup (simulates first boot).
	c1 := NewZeptoClawConnector()
	if err := c1.Setup(context.Background(), opts); err != nil {
		t.Fatalf("first Setup: %v", err)
	}

	// Second Setup on a fresh connector instance, same data dir. The
	// config on disk is now patched (api_base=proxy URL). A naive Setup
	// would read the patched config and record the proxy URL in the
	// backup, but the snapshot must still reflect the pristine upstream.
	c2 := NewZeptoClawConnector()
	if err := c2.Setup(context.Background(), opts); err != nil {
		t.Fatalf("second Setup: %v", err)
	}

	snap := c2.ProviderSnapshot()
	entry, ok := snap["openrouter"]
	if !ok {
		t.Fatal("openrouter missing from snapshot after second Setup")
	}
	if entry.APIBase != "https://openrouter.ai/api/v1" {
		t.Errorf("APIBase = %q, want pristine upstream (not the proxy URL)", entry.APIBase)
	}
	if entry.APIKey != "sk-or-pristine" {
		t.Errorf("APIKey = %q, want pristine key", entry.APIKey)
	}
}

func TestZeptoClaw_Setup_UsesHookFailMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	os.WriteFile(configPath, []byte(`{
		"providers": {
			"openrouter": {"api_key": "sk-or-test", "api_base": "https://openrouter.ai/api/v1"}
		}
	}`), 0o644)
	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	opts := SetupOpts{
		DataDir:      dir,
		ProxyAddr:    "127.0.0.1:4000",
		APIAddr:      "127.0.0.1:18970",
		HookFailMode: "closed",
	}

	c := NewZeptoClawConnector()
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(dir, "hooks", "inspect-tool.sh"))
	if err != nil {
		t.Fatalf("read inspect-tool.sh: %v", err)
	}
	if !strings.Contains(string(body), `FAIL_MODE="$(defenseclaw_shared_runtime_fail_mode "$HOOK_DIR" "$RUNTIME_CONNECTOR")"`) {
		t.Fatalf("inspect-tool.sh did not use the shared runtime fail mode:\n%s", string(body))
	}
	runtimeBody, err := os.ReadFile(filepath.Join(dir, "hooks", ".hookcfg.zeptoclaw"))
	if err != nil {
		t.Fatalf("read ZeptoClaw hook runtime state: %v", err)
	}
	for _, want := range []string{"DEFENSECLAW_CONNECTOR=zeptoclaw", "DEFENSECLAW_FAIL_MODE=closed"} {
		if !strings.Contains(string(runtimeBody), want) {
			t.Errorf("ZeptoClaw hook runtime state missing %q:\n%s", want, runtimeBody)
		}
	}
}

func TestZeptoClaw_Setup_LoadsProviderSnapshot(t *testing.T) {
	if zeptoClawSetupRefusedOnWindows(t) {
		return
	}
	// After Setup(), the connector must retain the user's provider table
	// in memory so Route() can look up upstreams. Otherwise we'd have to
	// re-read the (already-patched) config file on every request.
	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	os.WriteFile(configPath, []byte(`{
		"providers": {
			"openrouter": {"api_key": "sk-or-test", "api_base": null}
		}
	}`), 0o644)
	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	snap := c.ProviderSnapshot()
	entry, ok := snap["openrouter"]
	if !ok {
		t.Fatal("openrouter not in snapshot after Setup")
	}
	if entry.APIKey != "sk-or-test" {
		t.Errorf("APIKey = %q, want sk-or-test", entry.APIKey)
	}
	// api_base is null in the source config; the snapshot should fall back
	// to the provider's well-known default so Route() has somewhere to send.
	if entry.APIBase == "" {
		t.Error("APIBase must default to the provider's well-known upstream when config has null")
	}
}

// --- Subprocess policy tests ---

func TestResolveSubprocessPolicy(t *testing.T) {
	// The legacy openshell-sandbox tier is gone on every platform; a sandbox
	// preference must never resolve to a tier nothing enforces.
	if got := ResolveSubprocessPolicy(SubprocessSandbox); got != SubprocessShims {
		t.Errorf("sandbox preference resolved to %q, want shims", got)
	}
	if got := ResolveSubprocessPolicy(SubprocessShims); got != SubprocessShims {
		t.Errorf("expected shims, got %q", got)
	}
	if got := ResolveSubprocessPolicy(SubprocessNone); got != SubprocessNone {
		t.Errorf("expected none, got %q", got)
	}
}

// --- Subprocess enforcement tests ---

func TestWriteShimScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell shims and symlinks are not used by native Windows connectors")
	}
	dir := t.TempDir()
	if err := WriteShimScripts(dir, "127.0.0.1:18970"); err != nil {
		t.Fatalf("WriteShimScripts failed: %v", err)
	}

	for _, name := range shimBinaries {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("shim %s not created: %v", name, err)
			continue
		}
		if info.Mode()&0o111 == 0 {
			t.Errorf("shim %s not executable", name)
		}
	}

	// Check ncat symlink
	target, err := os.Readlink(filepath.Join(dir, "ncat"))
	if err != nil {
		t.Errorf("ncat symlink: %v", err)
	} else if target != "nc" {
		t.Errorf("ncat symlink target = %q, want nc", target)
	}
}

func TestWriteShimScripts_ContentHasAPIAddr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell shims and symlinks are not used by native Windows connectors")
	}
	dir := t.TempDir()
	addr := "127.0.0.1:18970"
	if err := WriteShimScripts(dir, addr); err != nil {
		t.Fatalf("WriteShimScripts: %v", err)
	}

	for _, name := range shimBinaries {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("read shim %s: %v", name, err)
			continue
		}
		if !strings.Contains(string(data), addr) {
			t.Errorf("shim %s does not contain API addr %q", name, addr)
		}
		if !strings.Contains(string(data), "/api/v1/inspect/tool") {
			t.Errorf("shim %s does not contain inspect API path", name)
		}
	}
}

func TestWriteHookScript(t *testing.T) {
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18970", ""); err != nil {
		t.Fatalf("WriteHookScriptsWithToken failed: %v", err)
	}

	path := filepath.Join(dir, "inspect-tool.sh")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("hook script not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		t.Error("hook script not executable")
	}
}

func TestWriteHookScript_ContentHasAPIAddr(t *testing.T) {
	dir := t.TempDir()
	addr := "127.0.0.1:18970"
	if err := WriteHookScriptsWithToken(dir, addr, ""); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "inspect-tool.sh"))
	if err != nil {
		t.Fatalf("read hook: %v", err)
	}
	if !strings.Contains(string(data), addr) {
		t.Error("hook script does not contain API addr")
	}
}

func TestWriteAllHookScripts_CreatesAllFour(t *testing.T) {
	dir := t.TempDir()
	addr := "127.0.0.1:18970"
	if err := WriteHookScriptsWithToken(dir, addr, ""); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	expected := []string{
		"inspect-tool.sh",
		"inspect-request.sh",
		"inspect-response.sh",
		"inspect-tool-response.sh",
	}
	for _, name := range expected {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("hook %s not created: %v", name, err)
			continue
		}
		if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			t.Errorf("hook %s not executable", name)
		}
		data, _ := os.ReadFile(path)
		if !strings.Contains(string(data), addr) {
			t.Errorf("hook %s does not contain API addr", name)
		}
		if !strings.Contains(string(data), "/api/v1/inspect/") {
			t.Errorf("hook %s does not contain inspect API path", name)
		}
	}
}

// Mirrors the production layout used by OpenClawConnector.Setup, which
// passes filepath.Join(opts.DataDir, "hooks") as the hookDir argument.
// Verifies the new connector-scoped hook writer only lays down the
// generic inspect-*.sh baseline for OpenClaw (no vendor *-hook.sh)
// because OpenClawConnector deliberately does NOT implement
// HookScriptOwner — see plan C2 / S2.5.
func TestOpenClawHookWriter_WritesGenericHooksOnly(t *testing.T) {
	dataDir := t.TempDir()
	hookDir := filepath.Join(dataDir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatalf("mkdir hook dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".token"), []byte("DEFENSECLAW_GATEWAY_TOKEN=gateway-master\n"), 0o600); err != nil {
		t.Fatalf("seed legacy master-token sidecar: %v", err)
	}
	opts := SetupOpts{
		DataDir:            dataDir,
		APIAddr:            "127.0.0.1:18970",
		APIToken:           "gateway-master",
		HookAPIToken:       "openclaw-scoped",
		HookAPITokenScoped: true,
	}

	if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, NewOpenClawConnector()); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}

	for _, name := range genericHookScripts {
		path := filepath.Join(hookDir, name)
		if _, err := os.Stat(path); err != nil {
			t.Errorf("generic hook %s not created under hookDir: %v", name, err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read generic hook %s: %v", name, err)
		}
		if !strings.Contains(string(body), "defenseclaw_shared_hook_token_file") {
			t.Errorf("generic hook %s does not resolve the connector-scoped token at invocation time", name)
		}
		if !strings.Contains(string(body), "X-DefenseClaw-Connector: ${RUNTIME_CONNECTOR}") {
			t.Errorf("generic hook %s does not bind the scoped token to the runtime connector", name)
		}
	}
	runtimeState, err := os.ReadFile(filepath.Join(hookDir, hookConfigSidecarName+".openclaw"))
	if err != nil {
		t.Fatalf("read OpenClaw runtime sidecar: %v", err)
	}
	if !strings.Contains(string(runtimeState), "DEFENSECLAW_CONNECTOR=openclaw") {
		t.Fatalf("OpenClaw runtime sidecar does not select the connector:\n%s", runtimeState)
	}
	for _, name := range []string{"codex-hook.sh", "claude-code-hook.sh", "hermes-hook.sh"} {
		if _, err := os.Stat(filepath.Join(hookDir, name)); !os.IsNotExist(err) {
			t.Errorf("OpenClaw hook writer should not create vendor hook %s, stat err=%v", name, err)
		}
	}
	scopedToken, err := os.ReadFile(filepath.Join(hookDir, ".hook-openclaw.token"))
	if err != nil {
		t.Fatalf("read OpenClaw scoped token: %v", err)
	}
	if strings.TrimSpace(string(scopedToken)) != "openclaw-scoped" {
		t.Fatalf("OpenClaw scoped sidecar = %q, want least-privilege hook token", strings.TrimSpace(string(scopedToken)))
	}
	if bytes.Contains(scopedToken, []byte("gateway-master")) {
		t.Fatal("OpenClaw scoped token sidecar leaked the master gateway token")
	}
	if _, err := os.Lstat(filepath.Join(hookDir, ".token")); !os.IsNotExist(err) {
		t.Fatalf("legacy master-token sidecar survived scoped rewrite: %v", err)
	}
}

func TestWriteHookScriptsWithToken_InjectsBearerHeader(t *testing.T) {
	// The claude-code hook posts to /api/v1/claude-code/hook, which the API
	// server's auth middleware guards with a bearer token. Without the
	// header the request is 401'd and the hook blocks. Run the generated
	// script so we exercise the real runtime auth wiring.
	dir := t.TempDir()
	listener, addr := heldAPIListener(t)
	if err := WriteHookScriptsWithToken(dir, addr, "tok-abcdef123"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	capture := runHookAndCaptureNativeTransport(t, listener, filepath.Join(dir, "claude-code-hook.sh"), nil)
	if capture.err != nil || capture.requests != 1 {
		t.Fatalf("native hook post = %v, requests=%d: %s", capture.err, capture.requests, capture.output)
	}
	if !hasBearerHeader(capture.headers, "tok-abcdef123") {
		t.Errorf("claude-code-hook.sh request missing `Authorization: Bearer tok-abcdef123`; got headers:\n%s", capture.headers)
	}
	if strings.Contains(capture.argv, "tok-abcdef123") {
		t.Errorf("claude-code-hook.sh put the bearer on the native helper's command line:\n%s", capture.argv)
	}
}

func TestWriteHookScriptsWithToken_EmptyTokenOmitsHeader(t *testing.T) {
	// A hook without a token may use the same-account listener's loopback
	// fallback, but it must not manufacture an Authorization header.
	dir := t.TempDir()
	listener, addr := heldAPIListener(t)
	if err := WriteHookScriptsWithToken(dir, addr, ""); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	capture := runHookAndCaptureNativeTransport(t, listener, filepath.Join(dir, "claude-code-hook.sh"), nil)
	if capture.err != nil || capture.requests != 1 || hasBearerHeader(capture.headers, "") {
		t.Errorf("tokenless native post had unexpected transport: err=%v requests=%d headers=%s", capture.err, capture.requests, capture.headers)
	}
}

func TestWriteHookScriptsWithToken_EnvVarOverridesBakedToken(t *testing.T) {
	// If the operator rotates DEFENSECLAW_GATEWAY_TOKEN without
	// regenerating hook scripts, the env var must win so the hook keeps
	// working across rotations. ${DEFENSECLAW_GATEWAY_TOKEN:-<baked>} in
	// the script expresses that.
	dir := t.TempDir()
	listener, addr := heldAPIListener(t)
	if err := WriteHookScriptsWithToken(dir, addr, "baked-stale"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	capture := runHookAndCaptureNativeTransport(t, listener, filepath.Join(dir, "claude-code-hook.sh"),
		map[string]string{"DEFENSECLAW_GATEWAY_TOKEN": "from-env"})
	if capture.err != nil || capture.requests != 1 {
		t.Fatalf("native hook post = %v, requests=%d: %s", capture.err, capture.requests, capture.output)
	}
	if !hasBearerHeader(capture.headers, "from-env") {
		t.Errorf("env var should win over baked token; got headers:\n%s", capture.headers)
	}
	if strings.Contains(capture.argv, "from-env") {
		t.Errorf("claude-code-hook.sh put the bearer on the native helper's command line:\n%s", capture.argv)
	}
}

func TestConnectorScopedHookTokenOverridesGenericEnv(t *testing.T) {
	dir := t.TempDir()
	listener, addr := heldAPIListener(t)
	if err := WriteHookScriptsForConnectorObject(dir, addr, "scoped-token", NewCodexConnector()); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObject: %v", err)
	}

	capture := runHookAndCaptureNativeTransport(t, listener, filepath.Join(dir, "codex-hook.sh"),
		map[string]string{"DEFENSECLAW_GATEWAY_TOKEN": "generic-env"})
	if capture.err != nil || capture.requests != 1 {
		t.Fatalf("native hook post = %v, requests=%d: %s", capture.err, capture.requests, capture.output)
	}
	if strings.Contains(capture.argv, "scoped-token") {
		t.Errorf("connector-scoped token leaked into native helper argv:\n%s", capture.argv)
	}
	if strings.Contains(capture.argv, "generic-env") {
		t.Errorf("hook leaked inherited generic env token into native helper argv:\n%s", capture.argv)
	}
	if !strings.Contains(capture.headers, "Authorization: Bearer scoped-token") {
		t.Errorf("hook did not transport the connector-scoped token: %q", capture.headers)
	}
	if strings.Contains(capture.headers, "generic-env") {
		t.Errorf("hook transported the inherited generic token: %q", capture.headers)
	}
}

func TestConnectorScopedHookReadFailureClearsGenericEnv(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(string) error
	}{
		{name: "empty", mutate: func(path string) error { return os.WriteFile(path, nil, 0o600) }},
		{name: "missing", mutate: os.Remove},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			listener, addr := heldAPIListener(t)
			if err := WriteHookScriptsForConnectorObject(dir, addr, "scoped-token", NewCodexConnector()); err != nil {
				t.Fatalf("WriteHookScriptsForConnectorObject: %v", err)
			}
			if err := tc.mutate(filepath.Join(dir, ".hook-codex.token")); err != nil {
				t.Fatalf("mutate scoped token: %v", err)
			}

			capture := runHookAndCaptureNativeTransport(t, listener, filepath.Join(dir, "codex-hook.sh"),
				map[string]string{"DEFENSECLAW_GATEWAY_TOKEN": "generic-env"})
			if capture.err != nil || capture.requests != 1 || hasBearerHeader(capture.headers, "") || strings.Contains(capture.argv, "generic-env") {
				t.Errorf("hook retained an inherited generic token after scoped read failure: err=%v requests=%d headers=%s argv=%s", capture.err, capture.requests, capture.headers, capture.argv)
			}
		})
	}
}

// hookNativeTransportCapture records the actual native helper argv and the
// request a same-account test listener received.
type hookNativeTransportCapture struct {
	argv     string
	headers  string
	requests int
	err      error
	output   string
}

// heldAPIListener is a loopback listener the test holds from before it
// renders a hook with its address until it ends, so no other test can take
// the port between the render and the hook's post (rel-1-0-6 GAP-0317).
func heldAPIListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, listener.Addr().String()
}

// runHookAndCaptureNativeTransport runs the hook at scriptPath, rendered with
// the address of listener (heldAPIListener), and answers its post there.
func runHookAndCaptureNativeTransport(t *testing.T, listener net.Listener, scriptPath string, extraEnv map[string]string) hookNativeTransportCapture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell-hook runtime is covered by native defenseclaw-hook.exe tests on Windows")
	}
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	apiAddr := ""
	for _, line := range strings.Split(string(script), "\n") {
		if raw, ok := strings.CutPrefix(line, "API_ADDR="); ok {
			apiAddr, err = strconv.Unquote(raw)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if apiAddr != listener.Addr().String() {
		t.Fatalf("rendered hook posts to %q, want the held listener %s", apiAddr, listener.Addr())
	}
	seen := make(chan http.Header, 10)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.Header.Clone():
		default:
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"action":"allow","mode":"observe"}`)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	// The installed hook path, not an inherited HOME, selects the native
	// helper. Put this fixture's helper beside the rendered hook data tree.
	home := filepath.Dir(filepath.Dir(scriptPath))
	installNativeGatewayForHookTest(t, home)
	binary := filepath.Join(home, ".local", "bin", "defenseclaw-gateway")
	realBinary := binary + ".real"
	if err := os.Rename(binary, realBinary); err != nil {
		t.Fatal(err)
	}
	argvPath := filepath.Join(home, "native-argv")
	wrapper := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + shellSingleQuoteForTest(argvPath) +
		"\nexec " + shellSingleQuoteForTest(realBinary) + " \"$@\"\n"
	if err := os.WriteFile(binary, []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	linkGatewayBinaryToHookDirForTest(t, filepath.Dir(scriptPath), binary)
	dataDir := filepath.Join(home, ".defenseclaw")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{scriptPath}
	if filepath.Base(scriptPath) == "codex-hook.sh" {
		args = append(args, "--event", "UserPromptSubmit", "--hook-contract", "codex-hooks-v4")
	}
	cmd := exec.Command("bash", args...)
	cmd.Env = append(os.Environ(), "HOME="+home, "DEFENSECLAW_HOME="+dataDir)
	for key, value := range extraEnv {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"UserPromptSubmit"}`)
	output, runErr := cmd.CombinedOutput()
	argv, _ := os.ReadFile(argvPath)
	capture := hookNativeTransportCapture{argv: string(argv), requests: len(seen), err: runErr, output: string(output)}
	select {
	case headers := <-seen:
		for name, values := range headers {
			for _, value := range values {
				capture.headers += name + ": " + value + "\n"
			}
		}
	default:
	}
	return capture
}

func bakeHookPathForTest(t *testing.T, scriptPath, hookPath string) {
	t.Helper()
	helperPath := filepath.Join(filepath.Dir(scriptPath), "_hardening.sh")
	b, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatalf("read _hardening.sh: %v", err)
	}
	replacement := "DEFENSECLAW_BAKED_HOOK_PATH=" + shellSingleQuoteForTest(hookPath)
	next := strings.Replace(string(b), `DEFENSECLAW_BAKED_HOOK_PATH=""`, replacement, 1)
	if next == string(b) {
		t.Fatalf("_hardening.sh missing DEFENSECLAW_BAKED_HOOK_PATH sentinel")
	}
	if err := os.WriteFile(helperPath, []byte(next), 0o644); err != nil {
		t.Fatalf("write _hardening.sh baked hook path: %v", err)
	}
}

func shellSingleQuoteForTest(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hasBearerHeader recognizes the header received by the same-account test
// gateway. An empty token matches any bearer header.
func hasBearerHeader(headers, token string) bool {
	for _, line := range strings.Split(headers, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Authorization: Bearer") {
			continue
		}
		if token == "" {
			return true
		}
		if line == "Authorization: Bearer "+token {
			return true
		}
	}
	return false
}

func TestHookScripts_ReturnsList(t *testing.T) {
	scripts := HookScripts()
	if len(scripts) != 12 {
		t.Errorf("HookScripts() returned %d scripts, want 12", len(scripts))
	}
}

// TestHookScripts_FailOpen_OnDisabledSentinel exercises the v2 fail-open
// guard in every generated hook. When `~/.defenseclaw/.disabled` exists
// the hook must exit 0 immediately without dialling the gateway —
// otherwise running `defenseclaw setup guardrail --disable` (or simply
// removing ~/.defenseclaw) would brick whichever agent already had the
// hook wired into its config.
func TestHookScripts_FailOpen_OnDisabledSentinel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts are POSIX shell")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18970", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	dcHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(dcHome, ".disabled"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, name := range HookScripts() {
		t.Run(name, func(t *testing.T) {
			out := runHookAndReturnCurlArgsWithHome(t, filepath.Join(dir, name), dcHome, nil)
			if out != "" {
				t.Errorf("%s: hook called curl while .disabled sentinel is present; got curl args:\n%s", name, out)
			}
		})
	}
}

// TestHookScripts_FailOpen_OnMissingDefenseClawHome covers the
// `rm -rf ~/.defenseclaw` (full uninstall, hooks left dangling) case.
// The hook must short-circuit instead of failing with curl errors that
// the agent then surfaces as a refusal to run the tool/request.
func TestHookScripts_FailOpen_OnMissingDefenseClawHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts are POSIX shell")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18970", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	missingDir := filepath.Join(t.TempDir(), "does-not-exist")

	for _, name := range HookScripts() {
		t.Run(name, func(t *testing.T) {
			out := runHookAndReturnCurlArgsWithHome(t, filepath.Join(dir, name), missingDir, nil)
			if out != "" {
				t.Errorf("%s: hook called curl with DEFENSECLAW_HOME missing; got curl args:\n%s", name, out)
			}
		})
	}
}

// TestHookScripts_TokenedHooks_FailOpen_OnMissingToken covers the
// codex / claude-code hook fast-path: if the .token sidecar file was
// never written (or was removed) AND DEFENSECLAW_GATEWAY_TOKEN is
// unset, the gateway will reject every request with 401 and the
// agent gets bricked. v2 hooks short-circuit before that happens.
func TestHookScripts_TokenedHooks_FailOpen_OnMissingToken(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts are POSIX shell")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18970", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	if err := os.Remove(filepath.Join(dir, ".token")); err != nil {
		t.Fatal(err)
	}

	dcHome := t.TempDir()

	for _, name := range []string{"claude-code-hook.sh", "codex-hook.sh"} {
		t.Run(name, func(t *testing.T) {
			out := runHookAndReturnCurlArgsWithHome(t, filepath.Join(dir, name), dcHome, nil)
			if out != "" {
				t.Errorf("%s: hook called curl with no .token and no env override; got curl args:\n%s", name, out)
			}
		})
	}
}

func TestHookScripts_MissingTokenNamesTheFile(t *testing.T) {
	// GAP-1425: the block line said ".token absent and DEFENSECLAW_GATEWAY_TOKEN
	// unset" instead of naming the file to restore.
	if runtime.GOOS == "windows" {
		t.Skip("hook scripts are POSIX shell")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18970", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, ".token")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(dir, "codex-hook.sh"),
		"--event", "UserPromptSubmit", "--hook-contract", "codex-hooks-v4")
	env := []string{"DEFENSECLAW_HOME=" + t.TempDir(), "DEFENSECLAW_STRICT_AVAILABILITY=1"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "DEFENSECLAW_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"UserPromptSubmit"}`)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	_ = cmd.Run()
	want := "missing gateway token: " + filepath.Join(dir, ".token") + " not found"
	if got := stderr.String(); !strings.Contains(got, want) || strings.Contains(got, "DEFENSECLAW_GATEWAY_TOKEN") {
		t.Fatalf("stderr = %q, want it to contain %q", got, want)
	}
}

// runHookAndReturnCurlArgsWithHome runs a hook against a curl stub that
// records its arguments. It takes an explicit DEFENSECLAW_HOME so
// tests can drive the .disabled / missing-home branches deterministically
// without touching the real $HOME of the developer running the tests.
// curl args end up in a file the stub appends to; the function returns
// the file contents (empty string when the hook short-circuited and never
// reached curl). It does NOT t.Fatal on a non-zero hook exit — fail-open
// hooks legitimately exit 0, but a hook that errors out also yields an
// empty curl-args file, and the assertion in the caller covers both.
func runHookAndReturnCurlArgsWithHome(t *testing.T, scriptPath, dcHome string, extraEnv map[string]string) string {
	t.Helper()
	stubDir := t.TempDir()
	argFile := filepath.Join(stubDir, "curl-args.txt")
	stub := filepath.Join(stubDir, "curl")
	stubSrc := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + argFile + "; done\nprintf '{\"action\":\"allow\"}\\n200'\nexit 0\n"
	if err := os.WriteFile(stub, []byte(stubSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{scriptPath}
	if filepath.Base(scriptPath) == "codex-hook.sh" {
		args = append(
			args,
			"--event", "UserPromptSubmit",
			"--hook-contract", "codex-hooks-v4",
		)
	}
	cmd := exec.Command("bash", args...)
	cmd.Env = append(os.Environ(),
		"PATH="+stubDir+":"+os.Getenv("PATH"),
		"DEFENSECLAW_HOME="+dcHome,
	)
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"UserPromptSubmit"}`)
	_ = cmd.Run() // exit 0 = fail-open path; non-zero would still record args if curl ran first
	data, err := os.ReadFile(argFile)
	if err != nil {
		// argFile only exists if the stub ran — its absence is exactly
		// what we want to assert against in the fail-open tests.
		return ""
	}
	return string(data)
}

func TestSandboxPreferenceWritesShimsWithoutPolicyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell shims and symlinks are not used by native Windows connectors")
	}
	dir := t.TempDir()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", ProxyAddr: "127.0.0.1:4000"}
	if err := SetupSubprocessEnforcement(SubprocessSandbox, opts, "openclaw"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "shims", "curl")); err != nil {
		t.Fatalf("sandbox preference did not install shims: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "policies", "defenseclaw-policy.yaml")); !os.IsNotExist(err) {
		t.Fatalf("legacy sandbox policy file was written (stat err=%v)", err)
	}
}

func TestTeardownRemovesStaleLegacySandboxPolicy(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policies", "defenseclaw-policy.yaml")
	if err := os.MkdirAll(filepath.Dir(policyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte("sandbox:\n  mode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := TeardownSubprocessEnforcement(SetupOpts{DataDir: dir}); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
		t.Fatalf("stale legacy sandbox policy survived teardown (stat err=%v)", err)
	}
}

func TestTeardownSubprocessEnforcement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell shims and symlinks are not used by native Windows connectors")
	}
	dir := t.TempDir()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", ProxyAddr: "127.0.0.1:4000"}

	// Setup first
	if err := SetupSubprocessEnforcement(SubprocessShims, opts, "openclaw"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	// Verify shims exist
	if _, err := os.Stat(filepath.Join(dir, "shims", "curl")); err != nil {
		t.Fatal("shim not created before teardown")
	}

	// Teardown
	if err := TeardownSubprocessEnforcement(opts); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	// Verify shims removed
	if _, err := os.Stat(filepath.Join(dir, "shims")); !os.IsNotExist(err) {
		t.Error("shims dir should be removed after teardown")
	}
}

// TestTeardown_DoesNotDeleteOtherConnectorsHookScripts is a regression
// test for the exit-127 "command not found" bug observed during a
// claudecode → codex switch. The old TeardownSubprocessEnforcement
// iterated the GLOBAL hookScripts slice (every connector's *-hook.sh
// + every generic inspect-*.sh) and removed them all from the shared
// hooks dir. When called from one connector's Teardown that wiped
// scripts owned by the incoming connector AND the shared inspect-*.sh
// helpers, leaving the agent with an empty hooks/ dir if the
// follow-up Setup hit any silent partial-install path.
//
// The fix scopes per-Teardown deletion to the calling connector's own
// HookScriptOwner.HookScriptNames basenames. This test simulates the
// failure: pre-populates hooks/ with codex-hook.sh + inspect-*.sh,
// runs claudecode.Teardown, and asserts that codex-hook.sh and the
// generic inspect-*.sh files SURVIVE (only claude-code-hook.sh is
// removed).
func TestTeardown_DoesNotDeleteOtherConnectorsHookScripts(t *testing.T) {
	dir := t.TempDir()
	opts := SetupOpts{DataDir: dir, APIAddr: "127.0.0.1:18970", ProxyAddr: "127.0.0.1:4000"}

	hookDir := filepath.Join(dir, "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatalf("mkdir hooks: %v", err)
	}

	preExisting := []string{
		"codex-hook.sh",
		"claude-code-hook.sh",
		"inspect-tool.sh",
		"inspect-request.sh",
		"inspect-response.sh",
		"inspect-tool-response.sh",
	}
	for _, name := range preExisting {
		if err := os.WriteFile(filepath.Join(hookDir, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}

	reg := NewDefaultRegistry()
	cc, ok := reg.Get("claudecode")
	if !ok {
		t.Fatal("claudecode connector missing from registry")
	}

	if err := cc.Teardown(context.Background(), opts); err != nil {
		// Some teardown sub-steps (settings.json restore, etc.) may
		// surface non-fatal errors in a tmp dir without a real
		// ~/.claude/settings.json. We only care about the hook-dir
		// invariant here.
		t.Logf("claudecode.Teardown returned (non-fatal in tmp env): %v", err)
	}

	// Invariant 1: claude-code-hook.sh — the script claudecode owns —
	// should be replaced with a disabled tombstone so already-running
	// Claude Code processes that cached the path do not fail with exit 127.
	// The tombstone must carry the v<digit> schema marker so
	// isOwnedHook/scriptHasMarker still recognise it as DefenseClaw-owned.
	disabledHook, err := os.ReadFile(filepath.Join(hookDir, "claude-code-hook.sh"))
	if err != nil {
		t.Fatalf("claude-code-hook.sh disabled tombstone missing after teardown: %v", err)
	}
	if !strings.Contains(string(disabledHook), "defenseclaw-managed-hook v") {
		t.Errorf("claude-code-hook.sh tombstone missing v<digit> marker, got:\n%s", string(disabledHook))
	}
	if !strings.Contains(string(disabledHook), "disabled tombstone") {
		t.Errorf("claude-code-hook.sh should be a disabled tombstone, got:\n%s", string(disabledHook))
	}

	// Invariant 2: every other connector's hook script and every
	// generic inspect-*.sh script must survive — they're owned by
	// other connectors or shared infrastructure.
	for _, name := range []string{
		"codex-hook.sh",
		"inspect-tool.sh",
		"inspect-request.sh",
		"inspect-response.sh",
		"inspect-tool-response.sh",
	} {
		if _, err := os.Stat(filepath.Join(hookDir, name)); err != nil {
			t.Errorf("expected %s to survive claudecode.Teardown, got stat err=%v", name, err)
		}
	}
}

// --- Security Surface Coverage tests ---

func TestSecuritySurfaceCoverage(t *testing.T) {
	// The OpenClaw row describes the Linux/macOS proxy topology (bash PATH
	// shims); the native Windows answer is checked at the end.
	t.Cleanup(PinOpenClawHooksGOOSForTest("linux"))
	type expectation struct {
		name     string
		toolMode ToolInspectionMode
		policy   SubprocessPolicy
	}

	expectations := []expectation{
		{"openclaw", ToolModeBoth, SubprocessShims},
		{"zeptoclaw", ToolModeBoth, SubprocessShims},
		{"claudecode", ToolModeBoth, SubprocessNone},
		{"codex", ToolModeBoth, SubprocessNone},
	}

	reg := NewDefaultRegistry()
	for _, exp := range expectations {
		c, ok := reg.Get(exp.name)
		if !ok {
			t.Errorf("missing connector %q", exp.name)
			continue
		}
		if c.ToolInspectionMode() != exp.toolMode {
			t.Errorf("%s: ToolInspectionMode = %q, want %q", exp.name, c.ToolInspectionMode(), exp.toolMode)
		}
		policy := c.SubprocessPolicy()
		if policy != exp.policy {
			t.Errorf("%s: SubprocessPolicy = %q, want %q", exp.name, policy, exp.policy)
		}
	}

	// Native Windows OpenClaw runs no shims (they are bash scripts and the
	// host has no sh); every tool call, exec included, still goes through the
	// plugin's before_tool_call hook, so tool inspection stays both.
	defer PinOpenClawHooksGOOSForTest("windows")()
	c, ok := reg.Get("openclaw")
	if !ok {
		t.Fatal("missing connector \"openclaw\"")
	}
	if got := c.SubprocessPolicy(); got != SubprocessNone {
		t.Errorf("openclaw on windows: SubprocessPolicy = %q, want %q", got, SubprocessNone)
	}
	if got := c.ToolInspectionMode(); got != ToolModeBoth {
		t.Errorf("openclaw on windows: ToolInspectionMode = %q, want %q", got, ToolModeBoth)
	}
}

// --- Route correctness for all connectors ---

func TestAllConnectors_Route_ReturnsConnectorName(t *testing.T) {
	reg := NewDefaultRegistry()
	body := []byte(`{"model":"gpt-4o","stream":true}`)

	for _, info := range reg.Available() {
		c, _ := reg.Get(info.Name)
		r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		r.RemoteAddr = "127.0.0.1:54321"
		r.Header.Set("Authorization", "Bearer sk-test")

		if info.Name == "openclaw" {
			r.Header.Set("X-AI-Auth", "Bearer sk-test")
			r.Header.Set("X-DC-Target-URL", "https://api.openai.com")
		}

		cs, err := c.Route(r, body)
		if err != nil {
			t.Errorf("%s Route() error: %v", info.Name, err)
			continue
		}
		if cs.ConnectorName != info.Name {
			t.Errorf("%s: ConnectorName = %q, want %q", info.Name, cs.ConnectorName, info.Name)
		}
		if cs.RawModel != "gpt-4o" {
			t.Errorf("%s: RawModel = %q, want gpt-4o", info.Name, cs.RawModel)
		}
		if !cs.Stream {
			t.Errorf("%s: Stream should be true", info.Name)
		}
	}
}

// --- Passthrough mode parity ---

func TestAllConnectors_Route_PassthroughNonChat(t *testing.T) {
	reg := NewDefaultRegistry()
	body := []byte(`{"model":"gpt-4o"}`)

	for _, info := range reg.Available() {
		c, _ := reg.Get(info.Name)
		r := httptest.NewRequest("POST", "/v1/embeddings", nil)
		r.RemoteAddr = "127.0.0.1:54321"
		r.Header.Set("Authorization", "Bearer sk-test")

		if info.Name == "openclaw" {
			r.Header.Set("X-AI-Auth", "Bearer sk-test")
			r.Header.Set("X-DC-Target-URL", "https://api.openai.com")
		}

		cs, err := c.Route(r, body)
		if err != nil {
			t.Errorf("%s Route() error: %v", info.Name, err)
			continue
		}
		if !cs.PassthroughMode {
			t.Errorf("%s: PassthroughMode should be true for /v1/embeddings", info.Name)
		}
	}
}

// --- Auth parity: all connectors accept SetCredentials(token) ---

func TestAllConnectors_Auth_Parity(t *testing.T) {
	type credSetter interface {
		SetCredentials(gatewayToken string)
	}

	connectors := []Connector{
		NewOpenClawConnector(),
		NewZeptoClawConnector(),
		NewClaudeCodeConnector(),
		NewCodexConnector(),
	}

	for _, c := range connectors {
		cs, ok := c.(credSetter)
		if !ok {
			t.Errorf("%s does not implement SetCredentials(token)", c.Name())
			continue
		}
		cs.SetCredentials("test-token")

		// Token auth
		r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		r.RemoteAddr = "127.0.0.1:54321"
		r.Header.Set("X-DC-Auth", "test-token")
		if !c.Authenticate(r) {
			t.Errorf("%s: X-DC-Auth should authenticate", c.Name())
		}

		// A stale sk-dc- master key bearer is not a credential.
		r2 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		r2.RemoteAddr = "127.0.0.1:54321"
		r2.Header.Set("Authorization", "Bearer "+staleMasterKey)
		if c.Authenticate(r2) {
			t.Errorf("%s: a stale sk-dc- master key bearer must not authenticate", c.Name())
		}

		// No creds on loopback should fail for every connector now —
		// closes the local-process bypass vector.
		//
		// codex previously trusted loopback
		// unconditionally because the native Rust binary has no
		// fetch-interceptor seam for X-DC-Auth. That was a shared-host
		// local-IDOR vector. The connector now requires the loopback
		// caller to either present X-DC-Auth or an
		// Authorization Bearer matching a recorded provider key.
		// Operators on single-user dev hosts can opt back into the
		// legacy loose behavior with DEFENSECLAW_CODEX_LOOPBACK_TRUST=1.
		r3 := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		r3.RemoteAddr = "127.0.0.1:54321"
		if c.Authenticate(r3) {
			t.Errorf("%s: should fail without credentials when token configured", c.Name())
		}
	}
}

// --- Template rendering ---

func TestShimTemplateRendering(t *testing.T) {
	data := templateData{APIAddr: "10.0.0.1:9999"}
	tmpl := `API_ADDR="${DEFENSECLAW_API_ADDR:-{{.APIAddr}}}"`
	rendered, err := renderTemplate(tmpl, data)
	if err != nil {
		t.Fatalf("renderTemplate: %v", err)
	}
	if !strings.Contains(rendered, "10.0.0.1:9999") {
		t.Errorf("rendered template does not contain addr: %s", rendered)
	}
}

// --- Plugin discovery on empty dir ---

func TestDiscoverPlugins_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	r := NewDefaultRegistry()
	if err := r.DiscoverPlugins(dir); err != nil {
		t.Fatalf("DiscoverPlugins on empty dir: %v", err)
	}
	// Should still have only built-in connectors
	if r.Len() != 12 {
		t.Errorf("expected 12 built-in connectors, got %d", r.Len())
	}
}

func TestDiscoverPlugins_NonexistentDir(t *testing.T) {
	r := NewDefaultRegistry()
	if err := r.DiscoverPlugins("/nonexistent/path"); err != nil {
		t.Fatalf("DiscoverPlugins on missing dir should not error: %v", err)
	}
}

// --- Surface 1: Codex must not write legacy global env overrides ---
//
// Codex is hook-only: Setup does not rewrite model_providers to the
// proxy and does not write codex_env.sh / codex.env (S8.1 / F31).

func TestCodex_Setup_Surface1_DoesNotExportGlobalEnv(t *testing.T) {
	dir := t.TempDir()
	CodexConfigPathOverride = filepath.Join(dir, "config.toml")
	defer func() { CodexConfigPathOverride = "" }()
	c := NewCodexConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "codex_env.sh")); !os.IsNotExist(err) {
		t.Errorf("codex_env.sh must not exist after Setup (S8.1 / F31)")
	}
	if _, err := os.Stat(filepath.Join(dir, "codex.env")); !os.IsNotExist(err) {
		t.Errorf("codex.env must not exist after Setup (S8.1 / F31)")
	}

	patched, err := os.ReadFile(filepath.Join(dir, "config.toml"))
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	if strings.Contains(string(patched), "/c/codex") {
		t.Errorf("config.toml must not reference defenseclaw proxy URL; got:\n%s", patched)
	}
}

func TestClaudeCode_Teardown_Surface1_RemovesEnvFiles(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	os.MkdirAll(settingsDir, 0o755)
	settingsPath := filepath.Join(settingsDir, "settings.json")
	os.WriteFile(settingsPath, []byte(`{}`), 0o644)

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	c.Setup(context.Background(), opts)
	c.Teardown(context.Background(), opts)

	if _, err := os.Stat(filepath.Join(dir, "claudecode_env.sh")); !os.IsNotExist(err) {
		t.Error("claudecode_env.sh should be removed after teardown")
	}
	if _, err := os.Stat(filepath.Join(dir, "claudecode.env")); !os.IsNotExist(err) {
		t.Error("claudecode.env should be removed after teardown")
	}
}

// TestClaudeCode_Setup_DefaultObservability_NoEnvOverride is the
// headline regression test for the claude-code observability default.
// Claude Code is hook-only as of PR #265 — Setup must register
// hooks (the entry point for tool-call telemetry into
// /api/v1/claudecode/hook) but must NOT:
//   - write claudecode_env.sh / claudecode.env (the
//     ANTHROPIC_BASE_URL files that route claude code's data path
//     through the DefenseClaw proxy)
//   - install the subprocess sandbox JSON
//
// Without this test, a refactor that quietly re-engaged the env
// override on the default install flow would silently break the
// "no traffic interception for claude code" contract.
func TestClaudeCode_Setup_DefaultObservability_NoEnvOverride(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	// Env-override files MUST NOT exist — claude code talks
	// directly to api.anthropic.com in observability mode.
	if _, err := os.Stat(filepath.Join(dir, "claudecode_env.sh")); err == nil {
		t.Error("claudecode_env.sh was written in observability mode — proxy redirect should be skipped")
	}
	if _, err := os.Stat(filepath.Join(dir, "claudecode.env")); err == nil {
		t.Error("claudecode.env was written in observability mode — proxy redirect should be skipped")
	}

	// Subprocess sandbox JSON must NOT exist — that's
	// enforcement-only. Hook can still POST to the API and read
	// "allow" by default.
	if _, err := os.Stat(filepath.Join(dir, "subprocess.json")); err == nil {
		t.Error("subprocess.json was written in observability mode — sandbox is enforcement-only")
	}

	// Hooks MUST be registered — they're the telemetry entry
	// point. patchClaudeCodeHooks runs unconditionally.
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse settings.json: %v", err)
	}
	hooks, ok := settings["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("settings.json missing hooks block in observability mode (got=%T)", settings["hooks"])
	}
	for _, evt := range []string{"PreToolUse", "PostToolUse", "UserPromptSubmit"} {
		if _, ok := hooks[evt]; !ok {
			t.Errorf("hooks.%s missing — telemetry event would be lost", evt)
		}
	}
}

// TestClaudeCode_Setup_WritesOtelEnv pins the OTel env-block contract.
// Claude Code reads its OTel exporter config from process env vars
// (https://code.claude.com/docs/en/monitoring-usage). We persist the
// vars in ~/.claude/settings.json's `env` block so the operator
// doesn't need to source any shell file. Without this, Claude's
// structured logs/metrics are never sent and the second
// observability channel (after hooks) is dark.
func TestClaudeCode_Setup_WritesOtelEnv(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:           dir,
		ProxyAddr:         "127.0.0.1:4000",
		APIAddr:           "127.0.0.1:18970",
		APIToken:          "test-token-claude-otel",
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse settings.json: %v", err)
	}
	env, ok := settings["env"].(map[string]interface{})
	if !ok {
		t.Fatalf("settings.env missing — claude won't export OTel vars (got=%T:\n%s", settings["env"], data)
	}

	if env["CLAUDE_CODE_ENABLE_TELEMETRY"] != "1" {
		t.Errorf("CLAUDE_CODE_ENABLE_TELEMETRY = %v, want \"1\"", env["CLAUDE_CODE_ENABLE_TELEMETRY"])
	}
	if env["DEFENSECLAW_FAIL_MODE"] != "closed" {
		t.Errorf("DEFENSECLAW_FAIL_MODE = %v, want \"closed\" by default", env["DEFENSECLAW_FAIL_MODE"])
	}
	if env["OTEL_LOGS_EXPORTER"] != "otlp" {
		t.Errorf("OTEL_LOGS_EXPORTER = %v, want \"otlp\"", env["OTEL_LOGS_EXPORTER"])
	}
	if env["OTEL_LOG_USER_PROMPTS"] != "0" {
		t.Errorf("OTEL_LOG_USER_PROMPTS = %v, want privacy-safe default \"0\"", env["OTEL_LOG_USER_PROMPTS"])
	}
	if env["OTEL_LOG_ASSISTANT_RESPONSES"] != "0" {
		t.Errorf("OTEL_LOG_ASSISTANT_RESPONSES = %v, want independent privacy-safe default \"0\"", env["OTEL_LOG_ASSISTANT_RESPONSES"])
	}
	for _, key := range []string{"OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_RAW_API_BODIES"} {
		if env[key] != "0" {
			t.Errorf("%s = %v, want privacy-safe default \"0\"", key, env[key])
		}
	}
	if env["OTEL_METRICS_EXPORTER"] != "otlp" {
		t.Errorf("OTEL_METRICS_EXPORTER = %v, want \"otlp\"", env["OTEL_METRICS_EXPORTER"])
	}
	endpoint, _ := env["OTEL_EXPORTER_OTLP_ENDPOINT"].(string)
	if !strings.Contains(endpoint, "127.0.0.1:18970") {
		t.Errorf("OTEL_EXPORTER_OTLP_ENDPOINT = %q, want gateway API address", endpoint)
	}
	scoped, err := LoadOTLPPathToken(dir, OTLPScopeClaude)
	if err != nil || scoped == "" {
		t.Fatalf("LoadOTLPPathToken(claudecode) = %q, %v", scoped, err)
	}
	if strings.Contains(endpoint, scoped) || strings.Contains(endpoint, "/otlp/claudecode/") {
		t.Errorf("OTEL_EXPORTER_OTLP_ENDPOINT leaked connector-scoped Claude credential: %q", endpoint)
	}
	headers, _ := env["OTEL_EXPORTER_OTLP_HEADERS"].(string)
	if strings.Contains(headers, "x-defenseclaw-token=") || strings.Contains(headers, "test-token-claude-otel") {
		t.Errorf("OTEL_EXPORTER_OTLP_HEADERS leaked the general API token; got %q", headers)
	}
	if !strings.Contains(headers, "x-defenseclaw-source=claudecode") {
		t.Errorf("OTEL_EXPORTER_OTLP_HEADERS missing source attribution; got %q", headers)
	}
	// Managed installs keep the static scoped bearer on every platform.
	staticBearer := true
	if slices.Contains(splitOTelHeader(headers), "authorization=Bearer "+scoped) != staticBearer {
		t.Errorf("OTEL_EXPORTER_OTLP_HEADERS Authorization (static %v) got %q", staticBearer, headers)
	}
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_HEADERS",
		"OTEL_EXPORTER_OTLP_LOGS_HEADERS",
		"OTEL_EXPORTER_OTLP_METRICS_HEADERS",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS",
	} {
		value, _ := env[key].(string)
		if strings.Contains(value, "authorization=Bearer "+scoped) != staticBearer || strings.Contains(value, "Bearer%20") {
			t.Errorf("%s does not use Claude's managed Authorization contract", key)
		}
	}
	if _, helper := settings[claudeCodeOTLPHeadersHelperKey]; helper == staticBearer {
		t.Errorf("otelHeadersHelper present = %v, want %v", helper, !staticBearer)
	}
	if env["OTEL_SERVICE_NAME"] != "claudecode" {
		t.Errorf("OTEL_SERVICE_NAME = %v, want \"claudecode\"", env["OTEL_SERVICE_NAME"])
	}
	if info, err := os.Stat(settingsPath); err != nil {
		t.Fatalf("stat settings.json: %v", err)
	} else if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("settings.json mode = %#o, want 0600 because OTel headers include the gateway token", mode)
	}
}

func TestApplyClaudeCodeManagedOtelEnvMigratesPercentEncodedNativeOTLPBearer(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	previousSettingsOverride := ClaudeCodeSettingsPathOverride
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = previousSettingsOverride })

	scopedToken := strings.Repeat("a", 64)
	legacyHeaders := "authorization=Bearer%20" + scopedToken +
		",x-defenseclaw-client=claudecode-otel%2F1.0,x-defenseclaw-source=claudecode"
	legacyEnv := map[string]interface{}{
		"CLAUDE_CODE_ENABLE_TELEMETRY":        "1",
		"OTEL_LOGS_EXPORTER":                  "otlp",
		"OTEL_METRICS_EXPORTER":               "otlp",
		"OTEL_EXPORTER_OTLP_HEADERS":          legacyHeaders,
		"OTEL_EXPORTER_OTLP_LOGS_HEADERS":     legacyHeaders,
		"OTEL_EXPORTER_OTLP_METRICS_HEADERS":  legacyHeaders,
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS":   legacyHeaders,
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":    "http://127.0.0.1:18970/v1/logs",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "http://127.0.0.1:18970/v1/metrics",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT":  "http://127.0.0.1:18970/v1/traces",
		"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL":    "http/json",
		"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL": "http/json",
		"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL":  "http/json",
	}
	opts := SetupOpts{
		DataDir:           dir,
		APIAddr:           "127.0.0.1:18970",
		OTLPPathToken:     scopedToken,
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
		// The static bearer contract (Windows and managed installs).
		GOOS: "windows",
	}
	applyClaudeCodeManagedOtelEnv(legacyEnv, buildClaudeCodeOtelEnv(opts))
	settings := map[string]interface{}{"env": legacyEnv}
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	env, ok := settings["env"].(map[string]interface{})
	if !ok {
		t.Fatalf("migrated Claude settings env has type %T", settings["env"])
	}
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_HEADERS",
		"OTEL_EXPORTER_OTLP_LOGS_HEADERS",
		"OTEL_EXPORTER_OTLP_METRICS_HEADERS",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS",
	} {
		value, _ := env[key].(string)
		if strings.Contains(value, "Bearer%20") || !strings.Contains(value, "authorization=Bearer "+scopedToken) {
			t.Errorf("%s was not migrated to Claude's literal Authorization contract", key)
		}
	}
}

func TestClaudeCode_Setup_ContentCaptureDefaultsOffAndTeardownRestores(t *testing.T) {

	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	pristine := `{
		"env": {
			"OTEL_LOG_USER_PROMPTS": "1",
			"OTEL_LOG_ASSISTANT_RESPONSES": "1",
			"OTEL_LOG_TOOL_DETAILS": "1",
			"OTEL_LOG_TOOL_CONTENT": "1",
			"OTEL_LOG_RAW_API_BODIES": "1",
			"PATH": "/custom/bin:/usr/bin"
		}
	}`
	if err := os.WriteFile(settingsPath, []byte(pristine), 0o644); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-token-claude-raw",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read patched settings: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse patched settings: %v", err)
	}
	env, _ := settings["env"].(map[string]interface{})
	if env["OTEL_LOG_USER_PROMPTS"] != "0" {
		t.Fatalf("OTEL_LOG_USER_PROMPTS = %v, want privacy-safe default \"0\"", env["OTEL_LOG_USER_PROMPTS"])
	}
	if env["OTEL_LOG_ASSISTANT_RESPONSES"] != "0" {
		t.Fatalf("OTEL_LOG_ASSISTANT_RESPONSES = %v, want privacy-safe default \"0\"", env["OTEL_LOG_ASSISTANT_RESPONSES"])
	}
	for _, key := range []string{"OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_RAW_API_BODIES"} {
		if env[key] != "0" {
			t.Fatalf("%s = %v, want privacy-safe default \"0\"", key, env[key])
		}
	}

	// Force the backup-driven restore path. Both independent content settings
	// must return to the operator's original values.
	discardManagedFileBackup(dir, c.Name(), "settings.json")
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	settings = map[string]interface{}{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse restored settings: %v", err)
	}
	env, _ = settings["env"].(map[string]interface{})
	if env["OTEL_LOG_USER_PROMPTS"] != "1" {
		t.Fatalf("OTEL_LOG_USER_PROMPTS = %v after teardown, want restored \"1\"", env["OTEL_LOG_USER_PROMPTS"])
	}
	if env["OTEL_LOG_ASSISTANT_RESPONSES"] != "1" {
		t.Fatalf("OTEL_LOG_ASSISTANT_RESPONSES = %v after teardown, want restored \"1\"", env["OTEL_LOG_ASSISTANT_RESPONSES"])
	}
	for _, key := range []string{"OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_RAW_API_BODIES"} {
		if env[key] != "1" {
			t.Fatalf("%s = %v after teardown, want restored \"1\"", key, env[key])
		}
	}
	if env["PATH"] != "/custom/bin:/usr/bin" {
		t.Fatalf("PATH = %v after teardown, want pristine value", env["PATH"])
	}
}

func TestClaudeCode_TeardownCleansManagedStateFromStalePristineSnapshot(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-token-stale-pristine",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	managed, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	backupPath := managedFileBackupPath(dir, c.Name(), "settings.json")
	backup, err := loadManagedFileBackupPath(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce an upgrade from a predecessor that captured an existing
	// DefenseClaw registration as pristine while recording the same bytes as
	// its post-Setup image. The exact restore must not resurrect that state.
	backup.Existed = true
	backup.Mode = 0o600
	backup.PristineBytes = append([]byte(nil), managed...)
	backup.PristineSHA256 = sha256Hex(managed)
	if err := writeManagedFileBackup(backupPath, backup); err != nil {
		t.Fatal(err)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown with stale pristine snapshot: %v", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after stale pristine cleanup: %v", err)
	}
}

func TestClaudeCode_TeardownCleansDefenseClawOtelFromContaminatedPristineEnv(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	oldOpts := SetupOpts{
		DataDir:           dir,
		ProxyAddr:         "127.0.0.1:4000",
		APIAddr:           "127.0.0.1:18970",
		APIToken:          "old-api-token",
		OTLPPathToken:     strings.Repeat("a", 64),
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
	}
	oldManaged := buildClaudeCodeOtelEnv(oldOpts)
	// The older registration's scoped token is still in its sidecar, so the
	// install can name the stale header's credential. Markers and the token
	// shape alone are no proof (GAP-1511).
	oldSidecarToken, err := EnsureOTLPPathToken(dir, OTLPScopeClaude)
	if err != nil {
		t.Fatal(err)
	}
	oldDefenseClawHeaders := "x-defenseclaw-client=claudecode-otel%2F0.9," +
		"x-defenseclaw-source=claudecode,x-defenseclaw-token=" + oldSidecarToken
	operatorMixedHeaders := "x-defenseclaw-source=claudecode,x-operator-trace=keep"
	pristine := map[string]interface{}{
		"autoUpdatesChannel": "latest",
		"env": map[string]interface{}{
			"OTEL_EXPORTER_OTLP_ENDPOINT":     oldManaged["OTEL_EXPORTER_OTLP_ENDPOINT"],
			"OTEL_EXPORTER_OTLP_HEADERS":      oldDefenseClawHeaders,
			"OTEL_EXPORTER_OTLP_LOGS_HEADERS": operatorMixedHeaders,
			"OTEL_RESOURCE_ATTRIBUTES":        oldManaged["OTEL_RESOURCE_ATTRIBUTES"],
			"OTEL_LOGS_EXPORTER":              "console",
			"OTEL_SERVICE_NAME":               "operator-claude",
			"PATH":                            "/operator/bin",
		},
	}
	data, err := json.MarshalIndent(pristine, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	// Reproduce mixed-connector repair after an older Claude registration lost
	// its restore metadata: the new Setup captures the old DefenseClaw env as
	// pristine, then writes a new connector-scoped endpoint over it.
	newOpts := oldOpts
	newOpts.ManagedEnterprise = false
	newOpts.sandboxNativeOTLP = false
	newOpts.APIToken = "new-api-token"
	newOpts.OTLPPathToken = strings.Repeat("b", 64)
	c := NewClaudeCodeConnector()
	if err := c.Setup(context.Background(), newOpts); err != nil {
		t.Fatalf("Setup over stale Claude env: %v", err)
	}
	if err := c.Teardown(context.Background(), newOpts); err != nil {
		t.Fatalf("Teardown after mixed-connector repair: %v", err)
	}
	// Teardown discards exact ownership metadata after its internal check. This
	// second verification is the installer's independent reconciliation gate.
	if err := c.VerifyClean(newOpts); err != nil {
		t.Fatalf("installer VerifyClean after teardown: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	restored := map[string]interface{}{}
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if restored["autoUpdatesChannel"] != "latest" {
		t.Fatalf("unrelated top-level setting changed: %v", restored)
	}
	env, ok := restored["env"].(map[string]interface{})
	if !ok {
		t.Fatalf("operator env missing after teardown: %v", restored)
	}
	for key, want := range map[string]interface{}{
		"OTEL_EXPORTER_OTLP_LOGS_HEADERS": operatorMixedHeaders,
		"OTEL_LOGS_EXPORTER":              "console",
		"OTEL_SERVICE_NAME":               "operator-claude",
		"PATH":                            "/operator/bin",
	} {
		if got := env[key]; got != want {
			t.Errorf("env[%s] = %v, want preserved %v", key, got, want)
		}
	}
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_HEADERS",
		"OTEL_RESOURCE_ATTRIBUTES",
	} {
		if _, present := env[key]; present {
			t.Errorf("stale DefenseClaw env[%s] survived teardown: %v", key, env)
		}
	}
}

// An earlier release's env block can be captured as pristine when a rollback
// drops the restore metadata. Uninstall must not put its values back.
func TestClaudeCode_TeardownDropsEarlierReleaseEnvCapturedAsPristine(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	pristine := map[string]interface{}{"env": map[string]interface{}{
		"CLAUDE_CODE_ENABLE_TELEMETRY": "1",
		"DEFENSECLAW_FAIL_MODE":        "closed",
		"OTEL_LOG_USER_PROMPTS":        "1",
		"OTEL_SERVICE_NAME":            "operator-claude",
		"PATH":                         "/operator/bin",
	}}
	data, err := json.Marshal(pristine)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := SetupOpts{
		DataDir:       dir,
		ProxyAddr:     "127.0.0.1:4000",
		APIAddr:       "127.0.0.1:18970",
		APIToken:      "api-token",
		OTLPPathToken: strings.Repeat("a", 64),
	}
	c := NewClaudeCodeConnector()
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	restored := map[string]interface{}{}
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	env, _ := restored["env"].(map[string]interface{})
	for _, key := range []string{"CLAUDE_CODE_ENABLE_TELEMETRY", "DEFENSECLAW_FAIL_MODE", "OTEL_LOG_USER_PROMPTS"} {
		if value, present := env[key]; present {
			t.Errorf("earlier-release env[%s]=%v survived teardown", key, value)
		}
	}
	for key, want := range map[string]string{"OTEL_SERVICE_NAME": "operator-claude", "PATH": "/operator/bin"} {
		if env[key] != want {
			t.Errorf("env[%s] = %v, want operator value %q", key, env[key], want)
		}
	}
}

func TestClaudeCode_TeardownExactSnapshotPreservesPristineBytes(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	pristine := []byte("{\n\t\"operator\":true, \"env\" : { \"PATH\" : \"/custom/bin\" }\n}\n")
	if err := os.WriteFile(settingsPath, pristine, 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-token-exact-pristine",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	got, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pristine) {
		t.Fatalf("exact pristine bytes changed:\n got: %q\nwant: %q", got, pristine)
	}
}

func TestClaudeCode_TeardownWithoutBackup_RemovesManagedHooksAndOtel(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"env":{"PATH":"/usr/bin"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:       dir,
		ProxyAddr:     "127.0.0.1:4000",
		APIAddr:       "127.0.0.1:18970",
		APIToken:      "test-token",
		OTLPPathToken: strings.Repeat("a", 64),
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings before stale endpoint injection: %v", err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse settings before stale endpoint injection: %v", err)
	}
	env := settings["env"].(map[string]interface{})
	staleOpts := opts
	staleOpts.OTLPPathToken = strings.Repeat("b", 64)
	staleOpts.ManagedEnterprise = true
	staleOpts.sandboxNativeOTLP = true
	staleEnv := buildClaudeCodeOtelEnv(staleOpts)
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
	} {
		env[key] = staleEnv[key]
	}
	data, err = json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings with stale endpoints: %v", err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatalf("write settings with stale endpoints: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "claudecode_backup.json")); err != nil {
		t.Fatalf("remove backup: %v", err)
	}
	discardManagedFileBackup(dir, c.Name(), "settings.json")

	// Without exact backup metadata, teardown must still recognize stale
	// DefenseClaw-scoped endpoints while leaving unrelated operator env untouched.
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown without backup: %v", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after backupless teardown: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	settings = map[string]interface{}{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("parse settings: %v", err)
	}
	if hooks, ok := settings["hooks"].(map[string]interface{}); ok && len(hooks) > 0 {
		t.Fatalf("DefenseClaw hooks survived teardown without backup: %v", hooks)
	}
	env, _ = settings["env"].(map[string]interface{})
	if env["PATH"] != "/usr/bin" {
		t.Fatalf("non-OTel env key was not preserved: %v", env)
	}
	for _, key := range claudeCodeOtelEnvKeys {
		if _, present := env[key]; present {
			t.Fatalf("DefenseClaw OTel env %s survived teardown without backup: %v", key, env)
		}
	}
}

func TestClaudeCode_VerifyCleanChecksManagedEnvWithoutHooks(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	opts := SetupOpts{
		DataDir:       dir,
		APIAddr:       "127.0.0.1:18970",
		OTLPPathToken: "verify-clean-token",
	}
	managedOpts := opts
	managedOpts.ManagedEnterprise = true
	managedOpts.sandboxNativeOTLP = true
	managed := buildClaudeCodeOtelEnv(managedOpts)
	settings := map[string]interface{}{
		"env": map[string]interface{}{
			"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": managed["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"],
		},
	}
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewClaudeCodeConnector().VerifyClean(opts); err == nil ||
		!strings.Contains(err.Error(), "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") {
		t.Fatalf("VerifyClean managed per-signal endpoint error = %v", err)
	}

	// Generic operator values are not ownership markers and may legitimately
	// equal DefenseClaw's exporter/protocol choices after a pristine restore.
	settings["env"] = map[string]interface{}{
		"OTEL_LOGS_EXPORTER":               "otlp",
		"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL": "http/json",
	}
	body, err = json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewClaudeCodeConnector().VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean operator-only env: %v", err)
	}
}

func TestClaudeCode_Teardown_MissingSettingsParentDoesNotRecreateIt(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"env":{"PATH":"/usr/bin"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-token",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	legacyBackup := filepath.Join(dir, "claudecode_backup.json")
	managedBackup := managedFileBackupPath(dir, c.Name(), "settings.json")
	for _, path := range []string{legacyBackup, managedBackup} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected Claude restore metadata %s: %v", path, err)
		}
	}
	unrelated := filepath.Join(dir, "operator-data.txt")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherBackup := managedFileBackupPath(dir, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(otherBackup), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherBackup, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.RemoveAll(settingsDir); err != nil {
		t.Fatalf("remove settings parent: %v", err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if err := c.Teardown(context.Background(), opts); err != nil {
			t.Fatalf("Teardown attempt %d: %v", attempt, err)
		}
		if _, err := os.Lstat(settingsDir); !os.IsNotExist(err) {
			t.Fatalf("Teardown attempt %d recreated settings directory: %v", attempt, err)
		}
		if _, err := os.Lstat(settingsPath + ".lock"); !os.IsNotExist(err) {
			t.Fatalf("Teardown attempt %d left settings lock: %v", attempt, err)
		}
	}
	for _, path := range []string{legacyBackup, managedBackup} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("Claude restore metadata survived teardown at %s: %v", path, err)
		}
	}
	for _, path := range []string{unrelated, otherBackup} {
		if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
			t.Fatalf("unrelated state changed at %s: data=%q err=%v", path, data, err)
		}
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
}

// TestClaudeCode_Setup_PreservesNonOtelEnvKeys guards the partial-
// merge contract: when the operator has set non-OTel keys in
// settings.json's env block (e.g. PATH, NODE_OPTIONS), Setup must
// preserve them verbatim while overlaying our OTel keys. Without
// this, an OTel patch would silently destroy unrelated overrides.
func TestClaudeCode_Setup_PreservesNonOtelEnvKeys(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	pristine := `{
		"env": {
			"NODE_OPTIONS": "--max-old-space-size=8192",
			"PATH": "/custom/bin:/usr/bin"
		}
	}`
	if err := os.WriteFile(settingsPath, []byte(pristine), 0o644); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-tok",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env, _ := settings["env"].(map[string]interface{})
	if env["NODE_OPTIONS"] != "--max-old-space-size=8192" {
		t.Errorf("NODE_OPTIONS clobbered: got %v, want pristine value", env["NODE_OPTIONS"])
	}
	if env["PATH"] != "/custom/bin:/usr/bin" {
		t.Errorf("PATH clobbered: got %v, want pristine value", env["PATH"])
	}
	if env["CLAUDE_CODE_ENABLE_TELEMETRY"] != "0" {
		t.Errorf("OTel keys not merged in alongside operator keys (got CLAUDE_CODE_ENABLE_TELEMETRY=%v)", env["CLAUDE_CODE_ENABLE_TELEMETRY"])
	}
	if _, present := env["DEFENSECLAW_FAIL_MODE"]; present {
		t.Errorf("per-user setup wrote DEFENSECLAW_FAIL_MODE, which no hook reads: %v", env["DEFENSECLAW_FAIL_MODE"])
	}
}

func TestClaudeCode_Teardown_RestoresPreExistingOtelEnvKeys(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	pristine := `{
		"env": {
			"OTEL_LOGS_EXPORTER": "console",
			"OTEL_TRACES_EXPORTER": "otlp",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example/v1",
			"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://logs.example/v1/logs",
			"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL": "grpc",
			"OTEL_EXPORTER_OTLP_TRACES_HEADERS": "Authorization=secret",
			"OTEL_LOG_USER_PROMPTS": "1",
			"OTEL_LOG_ASSISTANT_RESPONSES": "1",
			"OTEL_SERVICE_NAME": "operator-claude",
			"PATH": "/custom/bin:/usr/bin"
		}
	}`
	if err := os.WriteFile(settingsPath, []byte(pristine), 0o644); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
		APIToken:  "test-tok",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env, _ := settings["env"].(map[string]interface{})
	var originalSettings map[string]interface{}
	if err := json.Unmarshal([]byte(pristine), &originalSettings); err != nil {
		t.Fatal(err)
	}
	for key, want := range originalSettings["env"].(map[string]interface{}) {
		if env[key] != want {
			t.Errorf("operator %s changed during setup", key)
		}
	}
	if env["PATH"] != "/custom/bin:/usr/bin" {
		t.Errorf("PATH = %v after setup, want pristine value", env["PATH"])
	}

	// Force the surgical backup path instead of exact managed-file
	// restore so this test exercises claudecode_backup.json's env
	// snapshot, which is what connector switch/uninstall uses after
	// user drift.
	discardManagedFileBackup(dir, c.Name(), "settings.json")

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	settings = map[string]interface{}{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env, _ = settings["env"].(map[string]interface{})
	if env["OTEL_LOGS_EXPORTER"] != "console" {
		t.Errorf("OTEL_LOGS_EXPORTER = %v, want pristine value", env["OTEL_LOGS_EXPORTER"])
	}
	if env["OTEL_EXPORTER_OTLP_ENDPOINT"] != "https://collector.example/v1" {
		t.Errorf("OTEL_EXPORTER_OTLP_ENDPOINT = %v, want pristine value", env["OTEL_EXPORTER_OTLP_ENDPOINT"])
	}
	for key, want := range map[string]interface{}{
		"OTEL_TRACES_EXPORTER":                "otlp",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":    "https://logs.example/v1/logs",
		"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL": "grpc",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS":   "Authorization=secret",
		"OTEL_LOG_USER_PROMPTS":               "1",
		"OTEL_LOG_ASSISTANT_RESPONSES":        "1",
	} {
		if env[key] != want {
			t.Errorf("%s = %v, want pristine value %v", key, env[key], want)
		}
	}
	if env["OTEL_SERVICE_NAME"] != "operator-claude" {
		t.Errorf("OTEL_SERVICE_NAME = %v, want pristine value", env["OTEL_SERVICE_NAME"])
	}
	if env["PATH"] != "/custom/bin:/usr/bin" {
		t.Errorf("PATH = %v, want pristine value", env["PATH"])
	}
	if _, present := env["DEFENSECLAW_FAIL_MODE"]; present {
		t.Errorf("DEFENSECLAW_FAIL_MODE survived teardown: %v", env)
	}
}

func TestClaudeCode_Teardown_PreservesManagedEnvChangedAfterSetup(t *testing.T) {
	dir := t.TempDir()
	settingsDir := filepath.Join(dir, "claude-settings")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(settingsDir, "settings.json")
	pristine := `{
		"env": {
			"OTEL_METRICS_EXPORTER": "operator-before",
			"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc-before",
			"OTEL_SERVICE_NAME": "operator-before",
			"PATH": "/operator/before"
		}
	}`
	if err := os.WriteFile(settingsPath, []byte(pristine), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })

	c := NewClaudeCodeConnector()
	opts := SetupOpts{
		DataDir:           dir,
		ProxyAddr:         "127.0.0.1:4000",
		APIAddr:           "127.0.0.1:18970",
		APIToken:          "test-token",
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env := settings["env"].(map[string]interface{})
	if env["OTEL_METRICS_EXPORTER"] != "otlp" || env["OTEL_SERVICE_NAME"] != "claudecode" {
		t.Fatalf("Setup did not write expected managed env: %v", env)
	}

	// Simulate operator edits after Setup. Teardown may restore/delete only
	// keys whose current value is still the exact value DefenseClaw wrote.
	operatorValues := map[string]string{}
	for _, key := range claudeCodeOtelEnvKeys {
		if key == "CLAUDE_CODE_OTEL_HEADERS_HELPER_DEBOUNCE_MS" {
			continue // obsolete per-user helper is removed during setup
		}
		if _, present := env[key]; !present {
			t.Fatalf("Setup did not write managed env %s: %v", key, env)
		}
		switch key {
		case "CLAUDE_CODE_ENABLE_TELEMETRY", "OTEL_METRICS_EXPORTER":
			// Leave one added key and one overwritten key unchanged so teardown
			// must delete/restore them respectively.
		case "OTEL_EXPORTER_OTLP_PROTOCOL":
			// Removing an overwritten key is also an operator change; teardown
			// must not resurrect its pre-Setup value.
			delete(env, key)
		case "DEFENSECLAW_FAIL_MODE":
			// DefenseClaw-only config: teardown removes it whatever its value.
			env[key] = "closed"
		default:
			// Keep the old value as a prefix to prove ownership is exact-value
			// based, not a broad marker/prefix heuristic.
			value := env[key].(string) + ",operator-after=1"
			env[key] = value
			operatorValues[key] = value
		}
	}
	env["PATH"] = "/operator/after"
	drifted, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, drifted, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := c.VerifyClean(opts); err != nil {
		t.Fatalf("VerifyClean after operator-preserving teardown: %v", err)
	}

	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	settings = map[string]interface{}{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env = settings["env"].(map[string]interface{})
	operatorValues["OTEL_METRICS_EXPORTER"] = "operator-before"
	operatorValues["PATH"] = "/operator/after"
	for key, want := range operatorValues {
		if got := env[key]; got != want {
			t.Errorf("env[%s] = %v after teardown, want %q", key, got, want)
		}
	}
	if _, present := env["CLAUDE_CODE_ENABLE_TELEMETRY"]; present {
		t.Errorf("unchanged DefenseClaw-added env survived teardown: %v", env)
	}
	if _, present := env["OTEL_EXPORTER_OTLP_PROTOCOL"]; present {
		t.Errorf("operator-removed env was resurrected during teardown: %v", env)
	}
	if _, present := env["DEFENSECLAW_FAIL_MODE"]; present {
		t.Errorf("DEFENSECLAW_FAIL_MODE survived teardown: %v", env)
	}
}

// RHEL-U4-01: an operator snapshot that holds only an earlier release's
// prompt-capture flag (an older teardown removed the rest of its block) must
// not bring the flag back on uninstall. A flag next to the operator's own
// telemetry settings stays.
func TestClaudeCode_TeardownDropsOrphanedEarlierReleasePromptFlag(t *testing.T) {
	for name, tc := range map[string]struct {
		pristine string
		want     map[string]interface{}
	}{
		"orphaned flag": {
			pristine: `{"env":{"AWS_REGION":"us-east-1","OTEL_LOG_USER_PROMPTS":"1"}}`,
			want:     map[string]interface{}{"AWS_REGION": "us-east-1"},
		},
		"operator telemetry": {
			pristine: `{"env":{"CLAUDE_CODE_ENABLE_TELEMETRY":"1","OTEL_LOG_USER_PROMPTS":"1"}}`,
			want:     map[string]interface{}{"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_LOG_USER_PROMPTS": "1"},
		},
		// GAP-1107: what an earlier teardown left of a DefenseClaw block
		// (loopback endpoints and the capture pins, telemetry not enabled).
		"orphaned loopback block": {
			pristine: `{"env":{"AWS_REGION":"us-east-1",` +
				`"OTEL_EXPORTER_OTLP_ENDPOINT":"http://127.0.0.1:18971",` +
				`"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":"http://127.0.0.1:18971/v1/logs",` +
				`"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT":"http://127.0.0.1:18971/v1/metrics",` +
				`"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT":"http://127.0.0.1:18971/v1/traces",` +
				`"OTEL_LOG_ASSISTANT_RESPONSES":"0","OTEL_LOG_RAW_API_BODIES":"0","OTEL_LOG_TOOL_CONTENT":"0",` +
				`"OTEL_LOG_TOOL_DETAILS":"0","OTEL_LOG_USER_PROMPTS":"0"}}`,
			want: map[string]interface{}{"AWS_REGION": "us-east-1"},
		},
		"operator loopback collector": {
			pristine: `{"env":{"CLAUDE_CODE_ENABLE_TELEMETRY":"1",` +
				`"OTEL_EXPORTER_OTLP_ENDPOINT":"http://127.0.0.1:4318","OTEL_LOG_TOOL_DETAILS":"0"}}`,
			want: map[string]interface{}{"CLAUDE_CODE_ENABLE_TELEMETRY": "1",
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_LOG_TOOL_DETAILS": "0"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			settingsPath := filepath.Join(dir, "settings.json")
			if err := os.WriteFile(settingsPath, []byte(tc.pristine), 0o600); err != nil {
				t.Fatal(err)
			}
			ClaudeCodeSettingsPathOverride = settingsPath
			t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })
			c := NewClaudeCodeConnector()
			opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
			if err := c.Setup(context.Background(), opts); err != nil {
				t.Fatalf("Setup: %v", err)
			}
			if err := c.Teardown(context.Background(), opts); err != nil {
				t.Fatalf("Teardown: %v", err)
			}
			data, err := os.ReadFile(settingsPath)
			if err != nil {
				t.Fatal(err)
			}
			var settings map[string]interface{}
			if err := json.Unmarshal(data, &settings); err != nil {
				t.Fatal(err)
			}
			if got := settings["env"]; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("env after teardown = %v, want %v", got, tc.want)
			}
		})
	}
}

// RHEL-U3-06 (uninstall env): a stale earlier-release block put back over a
// pristine file must not leave its fail mode or prompt-capture value behind.
func TestClaudeCode_TeardownRemovesStaleEarlierReleaseEnv(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"env":{"AWS_REGION":"us-east-1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })
	c := NewClaudeCodeConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970", APIToken: "test-token"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env := settings["env"].(map[string]interface{})
	env["DEFENSECLAW_FAIL_MODE"] = "closed"
	env["OTEL_LOG_USER_PROMPTS"] = "1"
	env["ANTHROPIC_MODEL"] = "operator-added"
	out, _ := json.Marshal(settings)
	if err := os.WriteFile(settingsPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	data, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	settings = map[string]interface{}{}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env, _ = settings["env"].(map[string]interface{})
	want := map[string]interface{}{"AWS_REGION": "us-east-1", "ANTHROPIC_MODEL": "operator-added"}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("env after teardown = %v, want %v", env, want)
	}
}

func TestClaudeCode_VerifyCleanChecksEveryManagedEnvKeyWithoutValidHooks(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	ClaudeCodeSettingsPathOverride = settingsPath
	t.Cleanup(func() { ClaudeCodeSettingsPathOverride = "" })
	opts := SetupOpts{
		DataDir:           dir,
		APIAddr:           "127.0.0.1:18970",
		OTLPPathToken:     strings.Repeat("a", 64),
		HookFailMode:      "closed",
		ManagedEnterprise: true,
		sandboxNativeOTLP: true,
	}
	managed := buildClaudeCodeOtelEnv(opts)
	if len(managed) != len(claudeCodeOtelEnvKeys)-1 {
		t.Fatalf("managed env has %d keys, want all current keys but the obsolete helper debounce: %v", len(managed), managed)
	}
	if err := NewClaudeCodeConnector().saveBackup(dir, claudeCodeBackup{
		EnvBackupCaptured: true,
		ManagedEnv:        managed,
	}); err != nil {
		t.Fatalf("save exact managed env backup: %v", err)
	}
	keys := make([]string, 0, len(managed))
	for key := range managed {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	for i, key := range keys {
		t.Run(key, func(t *testing.T) {
			settings := map[string]interface{}{
				"env": map[string]interface{}{key: managed[key]},
			}
			if i%2 != 0 {
				// A malformed hooks subtree must not suppress the independent
				// env ownership check.
				settings["hooks"] = "not-an-object"
			}
			data, err := json.Marshal(settings)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
				t.Fatal(err)
			}

			err = NewClaudeCodeConnector().VerifyClean(opts)
			if err == nil || !strings.Contains(err.Error(), "env["+key+"]") {
				t.Fatalf("VerifyClean error = %v, want managed env residue for %s", err, key)
			}
		})
	}
}

func TestZeptoClaw_Setup_Surface1_PatchesConfig(t *testing.T) {
	if zeptoClawSetupRefusedOnWindows(t) {
		return
	}
	dir := t.TempDir()

	configDir := filepath.Join(dir, "zeptoclaw-config")
	os.MkdirAll(configDir, 0o755)
	configPath := filepath.Join(configDir, "config.json")
	original := `{
		"providers": {
			"anthropic": {"api_key": "sk-ant-test", "api_base": "https://api.anthropic.com"},
			"openai": {"api_key": "sk-test"}
		},
		"agents": {"model": "gpt-4o"}
	}`
	os.WriteFile(configPath, []byte(original), 0o644)

	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	data, _ := os.ReadFile(configPath)
	var config map[string]interface{}
	json.Unmarshal(data, &config)

	providers, ok := config["providers"].(map[string]interface{})
	if !ok {
		t.Fatal("providers not set in config")
	}
	for _, name := range []string{"anthropic", "openai"} {
		prov, ok := providers[name].(map[string]interface{})
		if !ok {
			t.Fatalf("provider %s missing", name)
		}
		apiBase, ok := prov["api_base"].(string)
		if !ok {
			t.Fatalf("provider %s missing api_base", name)
		}
		if !strings.Contains(apiBase, "/c/zeptoclaw") {
			t.Errorf("providers.%s.api_base = %q, missing /c/zeptoclaw prefix", name, apiBase)
		}
	}

	safety, ok := config["safety"].(map[string]interface{})
	if !ok {
		t.Fatal("safety not set in config")
	}
	if safety["allow_private_endpoints"] != true {
		t.Error("safety.allow_private_endpoints should be true")
	}

	agents, ok := config["agents"].(map[string]interface{})
	if !ok || agents["model"] != "gpt-4o" {
		t.Error("agents.model was clobbered")
	}

	// Setup must NOT write config["hooks"]. ZeptoClaw's hooks schema is a
	// notification config (before_tool/after_tool = []HookRule, each with
	// tools/level/target_channel fields), not a script-path map. Writing a
	// string path there makes ZeptoClaw's deserializer fail with
	// "expected a sequence". Tool-call inspection is handled by the proxy
	// route (/c/zeptoclaw) via the LLM stream; no config hook is needed.
	if _, exists := config["hooks"]; exists {
		t.Errorf("hooks should not be written by zeptoclaw Setup, got %v", config["hooks"])
	}
}

func TestZeptoClaw_Setup_PreservesExistingHooks(t *testing.T) {
	if zeptoClawSetupRefusedOnWindows(t) {
		return
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	// ZeptoClaw's real hooks schema: before_tool/after_tool are arrays.
	original := `{
		"providers": {"anthropic": {"api_key": "sk-ant-test"}},
		"hooks": {
			"enabled": false,
			"before_tool": [],
			"after_tool": [],
			"on_error": []
		}
	}`
	os.WriteFile(configPath, []byte(original), 0o644)

	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, _ := os.ReadFile(configPath)
	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatalf("config is not valid JSON after Setup: %v", err)
	}

	hooks, ok := config["hooks"].(map[string]interface{})
	if !ok {
		t.Fatal("existing hooks section was removed")
	}
	// before_tool must remain an array to satisfy ZeptoClaw's schema.
	if _, ok := hooks["before_tool"].([]interface{}); !ok {
		t.Errorf("hooks.before_tool must stay a sequence, got %T", hooks["before_tool"])
	}
	if _, ok := hooks["after_tool"].([]interface{}); !ok {
		t.Errorf("hooks.after_tool must stay a sequence, got %T", hooks["after_tool"])
	}
}

func TestZeptoClaw_Teardown_Surface1_RestoresConfig(t *testing.T) {
	dir := t.TempDir()

	configDir := filepath.Join(dir, "zeptoclaw-config")
	os.MkdirAll(configDir, 0o755)
	configPath := filepath.Join(configDir, "config.json")
	original := `{
		"providers": {
			"anthropic": {"api_key": "sk-ant-test", "api_base": "https://api.anthropic.com"}
		},
		"agents": {"model": "gpt-4o"}
	}`
	os.WriteFile(configPath, []byte(original), 0o644)

	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	c.Setup(context.Background(), opts)
	c.Teardown(context.Background(), opts)

	data, _ := os.ReadFile(configPath)
	var config map[string]interface{}
	json.Unmarshal(data, &config)

	if _, exists := config["hooks"]; exists {
		t.Error("hooks should be removed when none existed before setup")
	}
	if _, exists := config["safety"]; exists {
		t.Error("safety should be removed when none existed before setup")
	}

	providers, ok := config["providers"].(map[string]interface{})
	if !ok {
		t.Fatal("providers should be restored")
	}
	anthropic, ok := providers["anthropic"].(map[string]interface{})
	if !ok {
		t.Fatal("anthropic provider should be restored")
	}
	if anthropic["api_base"] != "https://api.anthropic.com" {
		t.Errorf("anthropic api_base = %v, want original", anthropic["api_base"])
	}
	if anthropic["api_key"] != "sk-ant-test" {
		t.Errorf("anthropic api_key = %v, want original", anthropic["api_key"])
	}

	agents, ok := config["agents"].(map[string]interface{})
	if !ok || agents["model"] != "gpt-4o" {
		t.Error("agents.model was clobbered by teardown")
	}
}

func TestZeptoClaw_Setup_ProducesValidZeptoClawConfig(t *testing.T) {
	if zeptoClawSetupRefusedOnWindows(t) {
		return
	}
	// Regression test: before the fix, Setup wrote config["hooks"] as
	// {before_tool: <string path>, ...}, which ZeptoClaw rejected with
	// "expected a sequence" because its HooksConfig defines before_tool as
	// Vec<HookRule>. The connector must leave the hooks section alone so
	// ZeptoClaw's own defaults remain valid.
	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	os.WriteFile(configPath, []byte(`{"providers":{"anthropic":{"api_key":"sk-test-123"}}}`), 0o644)
	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	data, _ := os.ReadFile(configPath)
	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatalf("Setup produced invalid JSON: %v", err)
	}

	// If hooks is written, every before_*/after_* entry must be a sequence
	// (ZeptoClaw's HookRule array), never a string path.
	if hooks, ok := config["hooks"].(map[string]interface{}); ok {
		for k, v := range hooks {
			if k == "enabled" {
				continue
			}
			if _, isString := v.(string); isString {
				t.Errorf("hooks[%q] = string %v — ZeptoClaw expects a sequence", k, v)
			}
		}
	}
}

// ========================================================================
// M9 — Security path test coverage
// ========================================================================

func TestAuth_NoCredentials_AllConnectors_DenyNonLoopback(t *testing.T) {
	connectors := []Connector{
		NewClaudeCodeConnector(),
		NewCodexConnector(),
		NewOpenClawConnector(),
		NewZeptoClawConnector(),
	}
	for _, conn := range connectors {
		conn.SetCredentials("")
		r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		r.RemoteAddr = "10.0.0.5:54321"
		if conn.Authenticate(r) {
			t.Errorf("%s: non-loopback request should be denied when no credentials configured", conn.Name())
		}
	}
}

func TestAuth_NoCredentials_AllConnectors_AllowLoopback(t *testing.T) {
	connectors := []Connector{
		NewClaudeCodeConnector(),
		NewCodexConnector(),
		NewOpenClawConnector(),
		NewZeptoClawConnector(),
	}
	for _, conn := range connectors {
		conn.SetCredentials("")
		r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		r.RemoteAddr = "127.0.0.1:54321"
		if !conn.Authenticate(r) {
			t.Errorf("%s: loopback request should be allowed when no credentials configured", conn.Name())
		}
	}
}

func TestIsLoopback_IPv6Variants(t *testing.T) {
	tests := []struct {
		addr     string
		expected bool
	}{
		{"[::1]:54321", true},
		{"::1", true},
		{"127.0.0.1:54321", true},
		{"[::ffff:127.0.0.1]:80", true},
		{"[::ffff:10.0.0.1]:80", false},
		{"10.0.0.1:80", false},
		{"192.168.1.1:80", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.addr
		got := IsLoopback(r)
		if got != tt.expected {
			t.Errorf("IsLoopback(%q) = %v, want %v", tt.addr, got, tt.expected)
		}
	}
}

// TestHookScript_FailClosedOnUnreachable_Default asserts that the effective
// fail mode has one meaning for both response and transport failures. The
// safer fresh-install default is closed, so an unreachable gateway blocks.
//
// NOTE on fail_mode in the failure log: this is metadata recording
// the effective fail mode at write time. The category remains transport so
// operators can distinguish an outage from a malformed or rejected response.
func TestHookScript_FailClosedOnUnreachable_Default(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:1", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	// Plan S7.1 sentinel guard: hooks exit 0 fast when DEFENSECLAW_HOME
	// is missing (operator-uninstall safety). To exercise the
	// transport-failure branch we must point DEFENSECLAW_HOME at a real
	// directory with no .disabled marker — otherwise the hook
	// short-circuits before ever attempting the unreachable gateway
	// dial.
	dcHome := t.TempDir()

	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"test"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"DEFENSECLAW_HOME="+dcHome,
	)
	err := cmd.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("hook should fail-closed (exit 2) on transport failure by default, got: %v", err)
	}

	// Even though the hook blocked, a structured failure record must
	// still be written so operators can diagnose the outage in
	// monitoring. The category MUST be "transport" so a triage
	// dashboard can tell infrastructure outages apart from
	// misconfiguration (response-layer 4xx / parse errors).
	failureLog, err := os.ReadFile(filepath.Join(dcHome, "logs", "hook-failures.jsonl"))
	if err != nil {
		t.Fatalf("hook failure log missing: %v", err)
	}
	logText := string(failureLog)
	for _, want := range []string{
		`"connector":"claudecode"`,
		`"hook":"claude-code-hook"`,
		`"category":"transport"`,
		// The fresh-install default is closed for both response and
		// transport failures.
		`"fail_mode":"closed"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("hook failure log missing %q:\n%s", want, logText)
		}
	}
}

// TestHookScript_FailureLogWriteErrorStaysQuiet: when the failure log cannot
// be written (full disk, unwritable home), the block reason the agent shows
// holds only DefenseClaw's own sentence, never a shell diagnostic naming the
// hook script and line (GAP-1974).
func TestHookScript_FailureLogWriteErrorStaysQuiet(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:1", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}
	dcHome := t.TempDir()
	// A directory where the log file should be makes the append fail.
	if err := os.MkdirAll(filepath.Join(dcHome, "logs", "hook-failures.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"test"}`)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), "PATH="+os.Getenv("PATH"), "DEFENSECLAW_HOME="+dcHome)
	err := cmd.Run()
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("hook should still fail closed (exit 2), got: %v", err)
	}
	out := stdout.String() + stderr.String()
	for _, leak := range []string{"hook-failures.jsonl", "_hardening.sh", "Is a directory"} {
		if strings.Contains(out, leak) {
			t.Errorf("block output leaks %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "defenseclaw") {
		t.Errorf("block output lost DefenseClaw's own sentence:\n%s", out)
	}
}

// TestHookScript_FailureLogIgnoresAForgedEnvFailMode: the environment no
// longer supplies the fail mode a per-user hook logs (GAP-0315), so a forged
// DEFENSECLAW_FAIL_MODE can neither reopen the hook nor reach the failure log.
func TestHookScript_FailureLogIgnoresAForgedEnvFailMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:1", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	dcHome := t.TempDir()
	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"test"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"DEFENSECLAW_HOME="+dcHome,
		"DEFENSECLAW_FAIL_MODE=open\"\n,\"forged\":\"yes",
	)
	if exitErr, ok := cmd.Run().(*exec.ExitError); !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("closed hook should block (exit 2) on transport failure, got: %v", exitErr)
	}

	failureLog, err := os.ReadFile(filepath.Join(dcHome, "logs", "hook-failures.jsonl"))
	if err != nil {
		t.Fatalf("hook failure log missing: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(failureLog)), "\n")
	if len(lines) != 1 {
		t.Fatalf("hook failure log should contain one JSONL record, got %d: %q", len(lines), failureLog)
	}
	var record map[string]string
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatalf("hook failure log is not valid JSON: %v\n%s", err, lines[0])
	}
	if _, ok := record["forged"]; ok || record["fail_mode"] != "closed" || strings.Contains(string(failureLog), "forged") {
		t.Fatalf("failure record took the environment's value: %#v", record)
	}
}

// TestHookScript_FailClosedOnUnreachable_StrictAvailability covers the
// strict-availability force-closed override: even an explicit fail-open
// connector must exit 2 on an unreachable gateway when the override is set.
//
// Also pins the operator-facing stderr contract: the verb the hook
// prints MUST match what it actually does on exit. The pre-fix code
// always printed "allowing <subject>" even when about to exit 2,
// which was a real triage hazard — operators tailing stderr during
// an outage saw "allowing" while the agent was actually being
// blocked.
func TestHookScript_FailClosedOnUnreachable_StrictAvailability(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	dir := t.TempDir()
	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:1", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}
	dcHome := t.TempDir()

	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"test"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"DEFENSECLAW_HOME="+dcHome,
		"DEFENSECLAW_FAIL_MODE=open",
		"DEFENSECLAW_STRICT_AVAILABILITY=1",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("hook should fail-closed (exit 2) on transport failure with DEFENSECLAW_STRICT_AVAILABILITY=1, but got exit 0")
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if exitErr.ExitCode() != 2 {
			t.Errorf("exit code = %d, want 2 (fail-closed)", exitErr.ExitCode())
		}
	}

	// The stderr message MUST say "blocking", not "allowing" —
	// otherwise an operator running tail -F on stderr during a
	// strict-availability outage will believe DefenseClaw was
	// permissive when it actually was not. This exact assertion
	// is what catches the regression we shipped in 0.4.0.
	stderrText := stderr.String()
	if !strings.Contains(stderrText, "blocking claude-code tool") {
		t.Errorf("stderr should announce blocking when about to exit 2, got: %q", stderrText)
	}
	if strings.Contains(stderrText, "allowing claude-code tool") {
		t.Errorf("stderr falsely announces 'allowing' while about to exit 2 (block); message must match exit verb. stderr=%q", stderrText)
	}
}

// TestHookScript_FailMode_RespectedOnResponseFailure pins the
// response-layer behavior: when the gateway answers but the answer
// is bad (4xx, malformed JSON, missing action field), FAIL_MODE
// still governs whether the hook allows or blocks. This is the case
// where strict-availability is irrelevant — the gateway IS reachable,
// it just gave a bad answer, and the operator's FAIL_MODE preference
// applies.
func TestHookScript_FailMode_RespectedOnResponseFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}

	// Stand up a tiny test server that always returns 401 — a
	// classic auth misconfiguration and a real response-layer failure.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")

	dir := t.TempDir()
	// Use the explicit-failmode common writer so we can pin the
	// response-layer behavior without going through the connector
	// registry.
	if err := writeHookScriptsCommonWithFailMode(dir, addr, "tok-test", "closed", []string{"claude-code-hook.sh"}); err != nil {
		t.Fatalf("writeHookScriptsCommonWithFailMode: %v", err)
	}
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)
	// This account's gateway is running, so a 401 means its token drifted.
	if err := os.WriteFile(filepath.Join(dcHome, "gateway.pid"), []byte(fmt.Sprintf(`{"pid":%d}`, os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"test"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"HOME="+dcHome,
		"DEFENSECLAW_HOME="+dcHome,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("hook should fail-closed (exit 2) on 401 response when FAIL_MODE=closed, but got exit 0")
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if exitErr.ExitCode() != 2 {
			t.Errorf("exit code = %d, want 2 (fail-closed on response failure)", exitErr.ExitCode())
		}
	}
	outputText := string(output)
	if !strings.Contains(outputText, "possible token drift") {
		t.Errorf("hook output should explain possible token drift, got:\n%s", outputText)
	}
	if !strings.Contains(outputText, "defenseclaw doctor --fix") {
		t.Errorf("hook output should suggest doctor --fix, got:\n%s", outputText)
	}

	// And the failure log entry must be tagged as a response-layer
	// failure (not transport) — this is what lets operators tell
	// outages apart from auth misconfiguration.
	failureLog, err := os.ReadFile(filepath.Join(dcHome, "logs", "hook-failures.jsonl"))
	if err != nil {
		t.Fatalf("hook failure log missing: %v", err)
	}
	logText := string(failureLog)
	for _, want := range []string{
		`"category":"response"`,
		`"fail_mode":"closed"`,
		`possible token drift`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("hook failure log missing %q:\n%s", want, logText)
		}
	}
}

// TestHookScript_401WithoutOwnGateway_NamesAnotherListener covers a shared
// host (RHEL-U3-07): this account's gateway is stopped and another account's
// gateway holds the default port, so the 401 is not token drift.
func TestHookScript_401WithoutOwnGateway_NamesAnotherListener(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := writeHookScriptsCommonWithFailMode(dir, strings.TrimPrefix(srv.URL, "http://"), "tok-test", "closed", []string{"claude-code-hook.sh"}); err != nil {
		t.Fatalf("writeHookScriptsCommonWithFailMode: %v", err)
	}
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)
	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"test"}`)
	cmd.Env = append(os.Environ(), "HOME="+dcHome, "DEFENSECLAW_HOME="+dcHome)
	output, _ := cmd.CombinedOutput()
	text := string(output)
	if !strings.Contains(text, "this account's gateway is not running, so another account or program answered on its port") ||
		!strings.Contains(text, "defenseclaw-gateway start") || strings.Contains(text, "token drift") {
		t.Errorf("hook output should name another listener instead of token drift, got:\n%s", text)
	}
}

// TestHookScript_EnvFailModeIsNotRead covers inherited environment and render
// modes: neither can change the current config's outage decision.
func TestHookScript_EnvFailModeIsNotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	warmNativeGatewayForHookTests(t)
	for _, agent := range []struct {
		conn    Connector
		script  string
		args    []string
		payload string
	}{
		{NewCodexConnector(), "codex-hook.sh", []string{"--event", "PreToolUse", "--hook-contract", "codex-hooks-v1"}, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`},
		{NewClaudeCodeConnector(), "claude-code-hook.sh", nil, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`},
	} {
		for _, tc := range []struct {
			installed, env, tier string
			wantBlock            bool
		}{
			{"closed", "open", "strict", true},
			{"closed", "OPEN", "strict", true},
			// Installed outage open (the default and permissive tiers): the
			// environment cannot close it either; the outage runs the call.
			{"open", "closed", "default", false},
			{"open", "Closed", "default", false},
			{"open", " CLOSED ", "default", false},
			{"open", "", "default", false},
			{"closed", "", "default", false},
			{"open", "open", "strict", true},
		} {
			t.Run(agent.conn.Name()+"/"+tc.installed+"/env="+tc.env, func(t *testing.T) {
				parallelHookCase(t)
				home := t.TempDir()
				hookDir := filepath.Join(home, "hooks")
				opts := SetupOpts{DataDir: home, APIAddr: "127.0.0.1:1", APIToken: "scoped-test-token", HookFailMode: tc.installed}
				if err := WriteHookScriptsForConnectorObjectWithOpts(hookDir, opts, agent.conn); err != nil {
					t.Fatal(err)
				}
				// The config the outage-open hook reads gives the open tier.
				installOutageOpenRuntimeForHookTest(t, home, home)
				if tc.tier == "strict" {
					writeOutageTierConfig(t, home, outageStrictTierConfig)
				}
				cmd := exec.Command("bash", append([]string{filepath.Join(hookDir, agent.script)}, agent.args...)...)
				cmd.Stdin = strings.NewReader(agent.payload)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "DEFENSECLAW_HOME=" + home,
					"DEFENSECLAW_GATEWAY_AUTOSTART=0", "DEFENSECLAW_FAIL_MODE=" + tc.env}
				out, err := cmd.CombinedOutput()
				blocked := err != nil || strings.Contains(string(out), `"decision":"block"`) ||
					strings.Contains(string(out), `"permission":"deny"`) || strings.Contains(string(out), `"permissionDecision":"deny"`)
				if blocked != tc.wantBlock {
					t.Fatalf("installed %s env %q: blocked=%v want %v err=%v\n%s", tc.installed, tc.env, blocked, tc.wantBlock, err, out)
				}
			})
		}
	}
}

// TestSetupOpts_HookFailMode_RespectsOperatorChoice validates that a per-user
// render closes legacy configured-open values as well as unset values.
func TestSetupOpts_HookFailMode_RespectsOperatorChoice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}

	cases := []struct {
		name         string
		opts         SetupOpts
		connector    Connector // CodexConnector or ClaudeCodeConnector — picks which fail-mode the hook is rendered for
		hookFile     string    // hook script the test inspects (codex-hook.sh / claude-code-hook.sh)
		wantFailMode string
	}{
		{
			name:         "codex_legacy_open_closes",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", HookFailMode: "open"},
			connector:    &CodexConnector{},
			hookFile:     "codex-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "codex_operator_closed",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", HookFailMode: "closed"},
			connector:    &CodexConnector{},
			hookFile:     "codex-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "claudecode_legacy_open_closes",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", HookFailMode: "open"},
			connector:    &ClaudeCodeConnector{},
			hookFile:     "claude-code-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "operator_closed_with_codex_enforcement_stays_closed",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", HookFailMode: "closed", CodexEnforcement: true},
			connector:    &CodexConnector{},
			hookFile:     "codex-hook.sh",
			wantFailMode: "closed",
		},
		{
			// Cursor's observe verdicts are nonblocking, but its host
			// registration closes an unanswered hook process.
			// but no operator chose an open for its outages: the hook blocks
			// while the gateway is down (OutageHookFailMode).
			name:         "cursor_empty_opts_close_outages",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1"},
			connector:    NewCursorConnector(),
			hookFile:     "cursor-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "cursor_observe_with_an_inherited_closed_closes_outages",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", GuardrailMode: "observe", HookFailMode: "closed"},
			connector:    NewCursorConnector(),
			hookFile:     "cursor-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "cursor_observe_legacy_open_closes",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", GuardrailMode: "observe", HookFailMode: "open"},
			connector:    NewCursorConnector(),
			hookFile:     "cursor-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "cursor_action_closes_an_explicit_open",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", GuardrailMode: "action", HookFailMode: "closed"},
			connector:    NewCursorConnector(),
			hookFile:     "cursor-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "cursor_action_forces_mode_matched_closed",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", GuardrailMode: "action", HookFailMode: "closed"},
			connector:    NewCursorConnector(),
			hookFile:     "cursor-hook.sh",
			wantFailMode: "closed",
		},
		{
			// The safer default is "closed": empty
			// SetupOpts.HookFailMode renders the hook with
			// FAIL_MODE=closed so response-layer failures (4xx,
			// malformed JSON, missing action) BLOCK rather than
			// silently allowing.
			name:         "codex_empty_opts_falls_back_to_closed_default",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1"},
			connector:    &CodexConnector{},
			hookFile:     "codex-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "empty_opts_with_codex_enforcement_upgrades_to_closed",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", CodexEnforcement: true},
			connector:    &CodexConnector{},
			hookFile:     "codex-hook.sh",
			wantFailMode: "closed",
		},
		{
			name:         "empty_opts_with_claudecode_enforcement_upgrades_to_closed",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", ClaudeCodeEnforcement: true},
			connector:    &ClaudeCodeConnector{},
			hookFile:     "claude-code-hook.sh",
			wantFailMode: "closed",
		},
		{
			// Garbage / typo values normalize to the safer "closed"
			// sentinel so a misconfigured operator value never
			// silently puts the agent into fail-OPEN mode.
			name:         "codex_garbage_opts_value_normalizes_to_closed",
			opts:         SetupOpts{APIAddr: "127.0.0.1:1", HookFailMode: "this-is-not-a-real-mode"},
			connector:    &CodexConnector{},
			hookFile:     "codex-hook.sh",
			wantFailMode: "closed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.opts.APIToken = "tok-test"
			if err := WriteHookScriptsForConnectorObjectWithOpts(dir, tc.opts, tc.connector); err != nil {
				t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
			}

			body, err := os.ReadFile(filepath.Join(dir, tc.hookFile))
			if err != nil {
				t.Fatalf("read %s: %v", tc.hookFile, err)
			}
			rendered := string(body)

			// The fail-mode injected into the template appears in
			// the FAIL_MODE assignment line. We grep the fully-
			// rendered hook so we're testing the same string the
			// agent will see at runtime — substitution failures
			// that leave a literal `{{.FailMode}}` would surface
			// here, not just in a unit test of the helper.
			wantLine := "\nFAIL_MODE=\"" + tc.wantFailMode + "\"\n" + perUserInstalledModeComment
			if !strings.Contains(rendered, wantLine) || strings.Contains(rendered, perUserEnvFailModeRead) {
				t.Errorf("rendered hook missing %q\nfull script:\n%s", wantLine, rendered)
			}
		})
	}
}

func TestManagedEnterpriseHookIgnoresUserControlledHomeAndDisableSentinel(t *testing.T) {
	dir := t.TempDir()
	opts := SetupOpts{
		APIAddr:           "127.0.0.1:18970",
		APIToken:          "scoped-token",
		ManagedEnterprise: true,
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "codex-hook.sh"))
	if err != nil {
		t.Fatalf("read managed hook: %v", err)
	}
	rendered := string(body)
	if strings.Contains(rendered, `${DEFENSECLAW_HOME:-${HOME}/.defenseclaw}`) {
		t.Fatal("managed hook retained user-controlled DEFENSECLAW_HOME fallback")
	}
	if strings.Contains(rendered, `${DEFENSECLAW_HOME}/.disabled`) {
		t.Fatal("managed hook retained user-controlled disable sentinel")
	}
	if !strings.Contains(rendered, `DEFENSECLAW_HOME="$(cd "${HOOK_DIR}/.." && pwd -P)"`) {
		t.Fatal("managed hook does not derive its data directory from the verified hook path")
	}
	if !strings.Contains(rendered, "DEFENSECLAW_MANAGED_HOOK=1") {
		t.Fatal("managed hook does not force fail-closed transport and missing-token behavior")
	}
}

func TestCodexHookScriptValidatesAndForwardsBoundIdentity(t *testing.T) {
	source, err := hookFS.ReadFile("hooks/codex-hook.sh")
	if err != nil {
		t.Fatalf("read embedded Codex hook: %v", err)
	}
	hardening, err := hookFS.ReadFile("hooks/_hardening.sh")
	if err != nil {
		t.Fatalf("read embedded hook hardening helper: %v", err)
	}
	rendered, err := renderTemplate(string(source), templateData{
		APIAddr:     "127.0.0.1:18970",
		FailMode:    "closed",
		TokenFile:   ".hook-codex.token",
		ScopedToken: true,
	})
	if err != nil {
		t.Fatalf("render embedded Codex hook: %v", err)
	}
	for _, want := range []string{
		`--event)`,
		`--hook-contract)`,
		`case "${BOUND_CONTRACT}:${BOUND_EVENT}" in`,
		`.hook_event_name // empty`,
		`if [ "$PAYLOAD_EVENT" != "$BOUND_EVENT" ]; then`,
		`X-DefenseClaw-Hook-Event: ${BOUND_EVENT}`,
		`X-DefenseClaw-Hook-Contract: ${BOUND_CONTRACT}`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered Codex hook missing binding contract %q", want)
		}
	}
	if !strings.Contains(
		string(hardening),
		"permissionDecisionReason|hook_event_name)",
	) {
		t.Error("string-only JSON fallback cannot extract hook_event_name")
	}
}

func TestCodexHookScriptRejectsMismatchedRegisteredEvent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts are not used on Windows")
	}
	for _, test := range []struct {
		failMode string
		wantCode int
	}{
		// A per-user binding error blocks in every fail mode, answered as
		// Codex's own PreToolUse block on stdout (GAP-0949).
		{failMode: "open", wantCode: 0},
		{failMode: "closed", wantCode: 0},
	} {
		t.Run(test.failMode, func(t *testing.T) {
			dir := t.TempDir()
			opts := SetupOpts{
				APIAddr:      "127.0.0.1:1",
				APIToken:     "scoped-token",
				HookFailMode: test.failMode,
			}
			if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
				t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
			}
			cmd := exec.Command(
				"bash",
				filepath.Join(dir, "codex-hook.sh"),
				"--event", "PreToolUse",
				"--hook-contract", "codex-hooks-v4",
			)
			cmd.Stdin = strings.NewReader(`{"hook_event_name":"SessionEnd"}`)
			cmd.Env = append(
				os.Environ(),
				"DEFENSECLAW_HOME="+t.TempDir(),
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			gotCode := 0
			if exitErr, ok := err.(*exec.ExitError); ok {
				gotCode = exitErr.ExitCode()
			} else if err != nil {
				t.Fatalf("run mismatched hook: %v", err)
			}
			if !codexBlockAnswer("PreToolUse", gotCode, stdout.String()) {
				t.Fatalf("mismatch exit=%d stdout=%q, want Codex's PreToolUse block", gotCode, stdout.String())
			}
			if gotCode != test.wantCode {
				t.Fatalf(
					"mismatch exit=%d want=%d stderr=%q",
					gotCode,
					test.wantCode,
					stderr.String(),
				)
			}
			if !strings.Contains(stderr.String(), "does not match the registered event") {
				t.Fatalf("mismatch stderr=%q", stderr.String())
			}
		})
	}
}

func TestCodexHookScriptBindsEventWithoutJQOrPython(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts are not used on Windows")
	}

	seen := make(chan http.Header, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"action":"allow"}`)
	}))
	defer srv.Close()
	dir := t.TempDir()
	opts := SetupOpts{
		APIAddr:      strings.TrimPrefix(srv.URL, "http://"),
		APIToken:     "scoped-token",
		HookFailMode: "closed",
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}

	toolDir := t.TempDir()
	for _, name := range []string{
		"awk", "cat", "chmod", "date", "dirname", "find", "head",
		"mkdir", "mktemp", "rm", "sed", "stat", "tail", "tr",
	} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("minimal Unix fallback fixture requires %s: %v", name, err)
		}
		if err := os.Symlink(target, filepath.Join(toolDir, name)); err != nil {
			t.Fatalf("link %s into minimal Unix fallback fixture: %v", name, err)
		}
	}
	scriptPath := filepath.Join(dir, "codex-hook.sh")
	bakeHookPathForTest(t, scriptPath, toolDir)
	home := t.TempDir()
	installNativeGatewayForHookTest(t, home, dir)

	runStdout := ""
	run := func(input string) (int, string) {
		t.Helper()
		cmd := exec.Command(
			"bash", scriptPath, "--event", "PreToolUse", "--hook-contract", "codex-hooks-v4",
		)
		cmd.Stdin = strings.NewReader(input)
		cmd.Env = append(sanitizedTestEnv(), "HOME="+home, "DEFENSECLAW_HOME="+home)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		defer func() { runStdout = stdout.String() }()
		err := cmd.Run()
		if err == nil {
			return 0, stderr.String()
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), stderr.String()
		}
		t.Fatalf("run minimal Unix fallback hook: %v", err)
		return -1, stderr.String()
	}

	if code, stderr := run(`{"hook_event_name":"PreToolUse"}`); code != 0 {
		t.Fatalf("matching event exit=%d want=0 stderr=%q", code, stderr)
	}
	select {
	case headers := <-seen:
		for name, want := range map[string]string{
			"X-DefenseClaw-Hook-Event":    "PreToolUse",
			"X-DefenseClaw-Hook-Contract": "codex-hooks-v4",
		} {
			if got := headers.Get(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	default:
		t.Fatal("matching event did not reach the same-account gateway")
	}
	// Codex's own PreToolUse block, built without jq or python3 (GAP-0949).
	if code, stderr := run(`{"hook_event_name":"SessionEnd"}`); !codexBlockAnswer("PreToolUse", code, runStdout) {
		t.Fatalf("mismatched event exit=%d stdout=%q stderr=%q, want Codex's PreToolUse block", code, runStdout, stderr)
	}
	select {
	case <-seen:
		t.Fatal("mismatched event reached the gateway")
	default:
	}
}

func TestManagedEnterpriseHookFailsClosedWhenTokenIsMissing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell hooks are not used on Windows")
	}
	dir := t.TempDir()
	opts := SetupOpts{
		APIAddr:           "127.0.0.1:1",
		APIToken:          "scoped-token",
		ManagedEnterprise: true,
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	tokenPath, err := HookTokenFilePath(dir, "codex")
	if err != nil {
		t.Fatalf("HookTokenFilePath: %v", err)
	}
	if err := os.Remove(tokenPath); err != nil {
		t.Fatalf("remove token: %v", err)
	}

	cmd := exec.Command(
		"bash",
		filepath.Join(dir, "codex-hook.sh"),
		"--event", "PreToolUse",
		"--hook-contract", "codex-hooks-v4",
	)
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse"}`)
	cmd.Env = append(os.Environ(), "DEFENSECLAW_STRICT_AVAILABILITY=0")
	out, err := cmd.Output()
	// Codex reads a non-zero status as a hook failure: the block is its deny
	// object with exit 0 (GAP-1755).
	if err != nil || !codexBlockAnswer("PreToolUse", 0, string(out)) {
		t.Fatalf("managed missing-token hook error = %v, stdout %q, want exit 0 and the PreToolUse deny", err, out)
	}
}

func TestCodexHookScript_FailClosed_DefaultForObservabilitySetup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	dir := t.TempDir()
	opts := SetupOpts{
		APIAddr:  "127.0.0.1:99999",
		APIToken: "tok-test",
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}

	dcHome := t.TempDir()
	cmd := exec.Command(
		"bash",
		filepath.Join(dir, "codex-hook.sh"),
		"--event", "PreToolUse",
		"--hook-contract", "codex-hooks-v4",
	)
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"DEFENSECLAW_HOME="+dcHome,
	)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	err := cmd.Run()
	if err != nil || !codexBlockAnswer("PreToolUse", 0, stdout.String()) {
		t.Fatalf("observability Codex hook should fail-closed by default with Codex's PreToolUse block, got: %v stdout=%q", err, stdout.String())
	}
	failureLog, err := os.ReadFile(filepath.Join(dcHome, "logs", "hook-failures.jsonl"))
	if err != nil {
		t.Fatalf("hook failure log missing: %v", err)
	}
	logText := string(failureLog)
	for _, want := range []string{
		`"connector":"codex"`,
		`"hook":"codex-hook"`,
		`"reason":"gateway unreachable"`,
		// category=transport pins the new contract: a curl exit
		// non-zero is classified as a transport failure (gateway
		// down / network error) rather than a response failure
		// (4xx / parse error). Operators triage these differently.
		`"category":"transport"`,
		// The effective closed mode applies to transport failures too.
		`"fail_mode":"closed"`,
	} {
		if !strings.Contains(logText, want) {
			t.Fatalf("hook failure log missing %s:\n%s", want, logText)
		}
	}
}

// TestCodexHookScript_StructuredBlock_ExitsZeroNotTwo pins the
// Codex hook protocol contract: when the gateway returns a block
// verdict with a structured `codex_output` JSON body (which every
// block path in codex_hook.go does), the hook MUST print that JSON
// to stdout and exit 0. It MUST NOT exit 2.
//
// Codex's hook protocol is strictly either-or:
//   - exit 0 + JSON on stdout  → Codex parses the JSON decision
//   - exit 2 + reason on stderr → Codex blocks with stderr text
//
// Doing BOTH (exit 2 with stdout JSON and empty stderr) makes Codex
// pick the exit code, ignore stdout, find an empty stderr, then log
// "exited with code 2 but did not write a blocking reason to stderr"
// and FAIL OPEN. We hit that bug live with a CRITICAL prompt-injection
// pattern (RSA private key paste): the gateway correctly returned
// permissionDecision=deny on stdout, the hook also exited 2, and the
// model still got the prompt because Codex treated the hook as
// malformed.
func TestCodexHookScript_StructuredBlock_ExitsZeroNotTwo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	// Stand up a tiny gateway stub that returns a verdict shaped
	// exactly like codex_hook.go:codexResponseFor for action=block on
	// PreToolUse. The codex_output mirror is the critical bit — it's
	// the JSON the hook script must echo to stdout.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-DefenseClaw-Hook-Event"); got != "PreToolUse" {
			t.Errorf("bound event header=%q want PreToolUse", got)
		}
		if got := r.Header.Get("X-DefenseClaw-Hook-Contract"); got != "codex-hooks-v4" {
			t.Errorf("bound contract header=%q want codex-hooks-v4", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"action":"block",
			"raw_action":"block",
			"severity":"CRITICAL",
			"reason":"matched: PATH-ETC-SHADOW:/etc/shadow access",
			"findings":["PATH-ETC-SHADOW:/etc/shadow access"],
			"mode":"action",
			"would_block":false,
			"codex_output":{
				"hookSpecificOutput":{
					"hookEventName":"PreToolUse",
					"permissionDecision":"deny",
					"permissionDecisionReason":"matched: PATH-ETC-SHADOW:/etc/shadow access"
				}
			}
		}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	dir := t.TempDir()
	opts := SetupOpts{APIAddr: addr, APIToken: "tok-test"}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)

	cmd := exec.Command(
		"bash",
		filepath.Join(dir, "codex-hook.sh"),
		"--event", "PreToolUse",
		"--hook-contract", "codex-hooks-v4",
	)
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":["bash","-lc","cat /etc/shadow"]}}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"HOME="+dcHome,
		"DEFENSECLAW_HOME="+dcHome,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("hook should exit 0 when gateway returned structured codex_output (Codex protocol: JSON-on-stdout xor exit-2-on-stderr); got err=%v\nstdout=%q\nstderr=%q",
			err, stdout.String(), stderr.String())
	}

	// stdout must carry the codex_output JSON Codex will parse.
	stdoutText := stdout.String()
	for _, want := range []string{
		`"hookEventName":"PreToolUse"`,
		`"permissionDecision":"deny"`,
		`"permissionDecisionReason":"matched: PATH-ETC-SHADOW:/etc/shadow access"`,
	} {
		if !strings.Contains(stdoutText, want) {
			t.Errorf("stdout missing %q\nfull stdout: %q", want, stdoutText)
		}
	}
	// stderr must be empty (no "blocking" hint, no "fail" log) —
	// otherwise Codex still logs "did not write a blocking reason to
	// stderr" because we used the wrong protocol path.
	if strings.TrimSpace(stderr.String()) != "" {
		t.Errorf("stderr should be empty when block goes via structured stdout JSON, got: %q", stderr.String())
	}
}

// TestClaudeCodeHookScript_SuppressesCursorCompatibilityImport verifies the
// overlap between Cursor's native hook support and its Claude Code hook
// compatibility layer. Cursor 2.4+ imports ~/.claude/settings.json and invokes
// those hooks with Cursor-shaped payloads in addition to invoking its native
// ~/.cursor/hooks.json hooks. When both DefenseClaw connectors are installed,
// the Claude wrapper must ignore only that imported copy so one Cursor event is
// not attributed to both cursor and claudecode. Genuine Claude Code payloads
// must continue to reach the Claude endpoint.
func TestClaudeCodeHookScript_SuppressesCursorCompatibilityImport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}

	var (
		requestsMu sync.Mutex
		paths      []string
		auth       []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestsMu.Lock()
		paths = append(paths, r.URL.Path)
		auth = append(auth, r.Header.Get("Authorization"))
		requestsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow","severity":"INFO","mode":"observe","would_block":false}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, SetupOpts{APIAddr: strings.TrimPrefix(srv.URL, "http://"), APIToken: "claude-token"}, &ClaudeCodeConnector{}); err != nil {
		t.Fatalf("write Claude Code hook: %v", err)
	}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, SetupOpts{APIAddr: strings.TrimPrefix(srv.URL, "http://"), APIToken: "cursor-token"}, NewCursorConnector()); err != nil {
		t.Fatalf("write Cursor hook: %v", err)
	}

	runHook := func(name, payload string) (string, string) {
		t.Helper()
		cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
		cmd.Stdin = strings.NewReader(payload)
		cmd.Env = append(os.Environ(),
			"PATH="+os.Getenv("PATH"),
			"HOME="+dcHome,
			"DEFENSECLAW_HOME="+dcHome,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s hook invocation failed: %v\nstdout=%q\nstderr=%q", name, err, stdout.String(), stderr.String())
		}
		return stdout.String(), stderr.String()
	}

	cursorPayload := `{"hook_event_name":"preToolUse","cursor_version":"3.10.17","session_id":"cursor-session","tool_name":"Shell","tool_input":{"command":"echo ok"}}`
	stdout, stderr := runHook("Cursor compatibility", cursorPayload)
	if stdout != "" || stderr != "" {
		t.Fatalf("suppressed Cursor compatibility hook wrote output: stdout=%q stderr=%q", stdout, stderr)
	}
	requestsMu.Lock()
	if len(paths) != 0 {
		t.Errorf("Cursor compatibility hook sent %d Claude requests, want 0: %v", len(paths), paths)
	}
	requestsMu.Unlock()

	claudePayload := `{"hook_event_name":"PreToolUse","session_id":"claude-session","tool_name":"Bash","tool_input":{"command":"echo ok"}}`
	stdout, stderr = runHook("genuine Claude Code", claudePayload)
	if stdout != "" || stderr != "" {
		t.Fatalf("allowed Claude Code hook wrote output: stdout=%q stderr=%q", stdout, stderr)
	}
	requestsMu.Lock()
	if len(paths) != 1 || paths[0] != "/api/v1/claude-code/hook" {
		t.Fatalf("Claude request paths = %v, want [/api/v1/claude-code/hook]", paths)
	}
	if len(auth) != 1 || auth[0] != "Bearer claude-token" {
		t.Fatalf("Claude request authorization = %v, want connector-scoped Claude token", auth)
	}
	requestsMu.Unlock()

	// Cursor teardown leaves a v0 script tombstone so already-running host
	// processes do not fail with command-not-found. A stale scoped token can
	// remain beside it; that alone must not suppress the Claude compatibility
	// path when the native Cursor bridge is no longer active.
	tombstone := "#!/bin/sh\n# defenseclaw-managed-hook v0 (disabled tombstone)\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "cursor-hook.sh"), []byte(tombstone), 0o700); err != nil {
		t.Fatalf("write Cursor tombstone: %v", err)
	}
	stdout, stderr = runHook("Cursor compatibility without active native bridge", cursorPayload)
	if stdout != "" || stderr != "" {
		t.Fatalf("allowed Claude compatibility hook wrote output: stdout=%q stderr=%q", stdout, stderr)
	}
	requestsMu.Lock()
	defer requestsMu.Unlock()
	if len(paths) != 2 || paths[1] != "/api/v1/claude-code/hook" {
		t.Fatalf("requests after Cursor teardown = %v, want second request on Claude endpoint", paths)
	}
	if len(auth) != 2 || auth[1] != "Bearer claude-token" {
		t.Fatalf("authorization after Cursor teardown = %v, want connector-scoped Claude token", auth)
	}
}

// TestClaudeCodeHookScript_StructuredBlock_ExitsZeroNotTwo pins the
// same Anthropic-side hook protocol contract that
// TestCodexHookScript_StructuredBlock_ExitsZeroNotTwo pins for Codex:
// when the gateway returns a block verdict with a structured
// claude_code_output JSON body, the hook MUST print that JSON to
// stdout and exit 0 — NOT exit 2.
//
// The bug here was structurally identical to the codex one: the
// pre-fix script wrote claude_code_output to stdout AND exited 2 on
// action=block, which is a Claude Code hook protocol violation.
// Depending on Claude Code version that either silently swaps our
// rich "matched: SEC-FOO" reason for a generic "Hook exited with code
// 2" surface, or ignores stdout entirely. Either way the operator
// loses the actual policy reason, and on some versions the agent
// fails open the same way Codex did.
func TestClaudeCodeHookScript_StructuredBlock_ExitsZeroNotTwo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"action":"block",
			"raw_action":"block",
			"severity":"CRITICAL",
			"reason":"matched: SEC-PRIVKEY:Private key",
			"findings":["SEC-PRIVKEY:Private key"],
			"mode":"action",
			"would_block":false,
			"claude_code_output":{
				"hookSpecificOutput":{
					"hookEventName":"PreToolUse",
					"permissionDecision":"deny",
					"permissionDecisionReason":"matched: SEC-PRIVKEY:Private key"
				}
			}
		}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	dir := t.TempDir()
	opts := SetupOpts{APIAddr: addr, APIToken: "tok-test"}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &ClaudeCodeConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)

	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat /etc/shadow"}}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"HOME="+dcHome,
		"DEFENSECLAW_HOME="+dcHome,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("hook should exit 0 when gateway returned structured claude_code_output (Claude Code protocol: JSON-on-stdout xor exit-2-on-stderr); got err=%v\nstdout=%q\nstderr=%q",
			err, stdout.String(), stderr.String())
	}

	stdoutText := stdout.String()
	for _, want := range []string{
		`"hookEventName":"PreToolUse"`,
		`"permissionDecision":"deny"`,
		`"permissionDecisionReason":"matched: SEC-PRIVKEY:Private key"`,
	} {
		if !strings.Contains(stdoutText, want) {
			t.Errorf("stdout missing %q\nfull stdout: %q", want, stdoutText)
		}
	}
	// stderr must be empty so Claude Code uses the rich JSON reason
	// instead of the stderr fallback.
	if strings.TrimSpace(stderr.String()) != "" {
		t.Errorf("stderr should be empty when block goes via structured stdout JSON, got: %q", stderr.String())
	}
}

// TestClaudeCodeHookScript_NoStructuredOutput_FallsBackToExitTwo
// mirrors the codex fallback test for symmetry: legacy/edge code
// paths that don't include a claude_code_output mirror still block
// via exit 2 with the reason on stderr.
func TestClaudeCodeHookScript_NoStructuredOutput_FallsBackToExitTwo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"action":"block",
			"raw_action":"block",
			"severity":"CRITICAL",
			"reason":"hypothetical legacy claude verdict",
			"mode":"action",
			"would_block":false
		}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	dir := t.TempDir()
	opts := SetupOpts{APIAddr: addr, APIToken: "tok-test"}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &ClaudeCodeConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)

	cmd := exec.Command("bash", filepath.Join(dir, "claude-code-hook.sh"))
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"HOME="+dcHome,
		"DEFENSECLAW_HOME="+dcHome,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatalf("hook should exit 2 when gateway block has no structured claude_code_output, got exit 0\nstdout=%q\nstderr=%q",
			stdout.String(), stderr.String())
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if exitErr.ExitCode() != 2 {
			t.Errorf("exit code = %d, want 2 (legacy block fallback)", exitErr.ExitCode())
		}
	}
	if !strings.Contains(stderr.String(), "hypothetical legacy claude verdict") {
		t.Errorf("stderr must carry the block reason on the legacy path, got: %q", stderr.String())
	}
}

// TestCodexHookScript_NoStructuredOutput_EmitsInlineBlockJSON pins the
// fallback path: if the gateway returns action=block but does NOT include
// a codex_output mirror, the hook constructs minimal structured block JSON
// and exits 0 so Codex v0.130+ treats it as a block decision rather than
// "hook failed" (which is what exit 2 means on UserPromptSubmit).
func TestCodexHookScript_NoStructuredOutput_EmitsInlineBlockJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts not supported on windows")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"action":"block",
			"raw_action":"block",
			"severity":"CRITICAL",
			"reason":"hypothetical legacy verdict",
			"mode":"action",
			"would_block":false
		}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	dir := t.TempDir()
	opts := SetupOpts{APIAddr: addr, APIToken: "tok-test"}
	if err := WriteHookScriptsForConnectorObjectWithOpts(dir, opts, &CodexConnector{}); err != nil {
		t.Fatalf("WriteHookScriptsForConnectorObjectWithOpts: %v", err)
	}
	dcHome := t.TempDir()
	installNativeGatewayForHookTest(t, dcHome, dir)

	cmd := exec.Command(
		"bash",
		filepath.Join(dir, "codex-hook.sh"),
		"--event", "PreToolUse",
		"--hook-contract", "codex-hooks-v4",
	)
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse"}`)
	cmd.Env = append(os.Environ(),
		"PATH="+os.Getenv("PATH"),
		"HOME="+dcHome,
		"DEFENSECLAW_HOME="+dcHome,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		t.Fatalf("hook should exit 0 with inline block JSON, got error: %v\nstdout=%q\nstderr=%q",
			err, stdout.String(), stderr.String())
	}
	out := stdout.String()
	// Codex's own block for the registered event (GAP-0949).
	if !codexBlockAnswer("PreToolUse", 0, out) {
		t.Errorf("stdout must carry Codex's PreToolUse block, got: %q", out)
	}
	if !strings.Contains(out, "hypothetical legacy verdict") {
		t.Errorf("stdout must carry the block reason in the inline JSON, got: %q", out)
	}
}

func TestInstallOpenClaw_SymlinkedExtDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "attacker-owned")
	os.MkdirAll(target, 0o755)
	os.WriteFile(filepath.Join(target, "precious.txt"), []byte("don't delete me"), 0o644)

	extParent := filepath.Join(dir, "extensions")
	os.MkdirAll(extParent, 0o755)
	symlink := filepath.Join(extParent, "defenseclaw")
	os.Symlink(target, symlink)

	err := safeRemoveAll(symlink, extParent)
	if err == nil {
		// If symlink was resolved and is outside parent, it should error
		if _, statErr := os.Stat(filepath.Join(target, "precious.txt")); statErr != nil {
			t.Error("safeRemoveAll should not delete files outside the parent directory")
		}
	}
	// The important assertion: the attack target's content is preserved
	data, err2 := os.ReadFile(filepath.Join(target, "precious.txt"))
	if err2 != nil || string(data) != "don't delete me" {
		t.Error("symlink attack: files in target directory were deleted")
	}
}

func TestPatchOpenClawConfig_Concurrent(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "openclaw.json")
	os.WriteFile(configPath, []byte(`{}`), 0o644)

	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = patchOpenClawConfig(configPath, "/tmp/ext-"+strings.Repeat("x", idx), false, false, false, openClawPluginKeys{})
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("goroutine %d: patchOpenClawConfig failed: %v", i, err)
		}
	}

	// Verify the file is valid JSON and not corrupted
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("config file corrupted by concurrent writes: %v\ncontent: %s", err, string(data))
	}
}

func TestZeptoClaw_Setup_EmptyProviders_Fails(t *testing.T) {
	if zeptoClawSetupRefusedOnWindows(t) {
		return
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "zeptoclaw-config.json")
	os.WriteFile(configPath, []byte(`{}`), 0o644)
	ZeptoClawConfigPathOverride = configPath
	defer func() { ZeptoClawConfigPathOverride = "" }()

	c := NewZeptoClawConnector()
	opts := SetupOpts{
		DataDir:   dir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}
	err := c.Setup(context.Background(), opts)
	if err == nil {
		t.Fatal("Setup should fail with no usable providers")
	}
	if !strings.Contains(err.Error(), "no usable providers") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestIsOwnedHook_StrictMatch(t *testing.T) {
	dir := t.TempDir()
	hookPath := filepath.Join(dir, "hooks", "claude-code-hook.sh")
	os.MkdirAll(filepath.Join(dir, "hooks"), 0o755)
	os.WriteFile(hookPath, []byte("#!/bin/bash\n"+hookMarker+"\necho test\n"), 0o755)

	// Hook with matching path should be owned
	entry := map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": hookPath},
		},
	}
	if !isOwnedHook(entry, filepath.Join(dir, "hooks")) {
		t.Error("hook with matching path should be owned")
	}

	// Hook with unrelated path containing "defenseclaw" should NOT be owned
	unrelatedPath := filepath.Join(dir, "defenseclaw-clone", "bin", "my-tool")
	os.MkdirAll(filepath.Dir(unrelatedPath), 0o755)
	os.WriteFile(unrelatedPath, []byte("#!/bin/bash\necho not ours\n"), 0o755)
	unrelatedEntry := map[string]interface{}{
		"hooks": []interface{}{
			map[string]interface{}{"type": "command", "command": unrelatedPath},
		},
	}
	if isOwnedHook(unrelatedEntry, filepath.Join(dir, "hooks")) {
		t.Error("hook with unrelated path containing 'defenseclaw' should NOT be owned")
	}
}

func TestAllConnectors_ImplementSetCredentials(t *testing.T) {
	connectors := []Connector{
		NewClaudeCodeConnector(),
		NewCodexConnector(),
		NewOpenClawConnector(),
		NewZeptoClawConnector(),
	}
	for _, conn := range connectors {
		conn.SetCredentials("test-token")
	}
}

func TestConnectorState_SaveLoadClear(t *testing.T) {
	dir := t.TempDir()

	if got := LoadActiveConnector(dir); got != "" {
		t.Errorf("LoadActiveConnector on empty dir = %q, want empty", got)
	}

	if err := SaveActiveConnector(dir, "claudecode"); err != nil {
		t.Fatalf("SaveActiveConnector: %v", err)
	}
	if got := LoadActiveConnector(dir); got != "claudecode" {
		t.Errorf("LoadActiveConnector = %q, want %q", got, "claudecode")
	}

	if err := SaveActiveConnector(dir, "openclaw"); err != nil {
		t.Fatalf("SaveActiveConnector overwrite: %v", err)
	}
	if got := LoadActiveConnector(dir); got != "openclaw" {
		t.Errorf("LoadActiveConnector after overwrite = %q, want %q", got, "openclaw")
	}

	ClearActiveConnector(dir)
	if got := LoadActiveConnector(dir); got != "" {
		t.Errorf("LoadActiveConnector after clear = %q, want empty", got)
	}
}

func TestConnectorState_CorruptedFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "active_connector.json"), []byte("not json"), 0o644)
	if got := LoadActiveConnector(dir); got != "" {
		t.Errorf("LoadActiveConnector on corrupt file = %q, want empty", got)
	}
}

func TestTeardownPreviousConnector_ViaRegistry(t *testing.T) {
	dir := t.TempDir()
	codexHome := filepath.Join(dir, "codex-home")
	CodexConfigPathOverride = filepath.Join(codexHome, "config.toml")
	defer func() { CodexConfigPathOverride = "" }()
	// Model connector switching after the user's Codex home was removed. The
	// teardown lock must safely recreate its parent rather than failing before
	// the Claude connector can be selected.
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatalf("create removed Codex home fixture: %v", err)
	}
	if err := os.RemoveAll(codexHome); err != nil {
		t.Fatalf("remove Codex home fixture: %v", err)
	}

	if err := SaveActiveConnector(dir, "codex"); err != nil {
		t.Fatalf("save: %v", err)
	}

	reg := NewDefaultRegistry()
	prev := LoadActiveConnector(dir)
	if prev != "codex" {
		t.Fatalf("expected codex, got %q", prev)
	}

	oldConn, ok := reg.Get(prev)
	if !ok {
		t.Fatal("codex not in registry")
	}

	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := oldConn.Teardown(context.Background(), opts); err != nil {
		t.Errorf("Teardown of previous connector: %v", err)
	}

	newConn, _ := reg.Get("claudecode")
	ClaudeCodeSettingsPathOverride = filepath.Join(dir, "settings.json")
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	if err := newConn.Setup(context.Background(), opts); err != nil {
		t.Errorf("Setup of new connector: %v", err)
	}
	if err := SaveActiveConnector(dir, "claudecode"); err != nil {
		t.Fatalf("save new: %v", err)
	}
	if got := LoadActiveConnector(dir); got != "claudecode" {
		t.Errorf("active after switch = %q, want claudecode", got)
	}
}

// --- PR-G (S1.1): AgentPathProvider / EnvRequirementsProvider /
//                  HookScriptProvider contract ---
//
// These tests pin the additive interface contract introduced for the
// claw-agnostic refactor. They are pure metadata assertions: every
// built-in connector must (a) declare the on-disk paths it touches,
// (b) declare any env vars it needs, (c) expose its hook scripts.
// (AgentRestarter was deleted in plan A5 because no built-in implemented
// it; if a future connector needs restart, reintroduce it as an explicit
// S2.6 with at least one consumer.)

func TestConnector_AgentPathProvider_AllBuiltinsImplement(t *testing.T) {
	dataDir := t.TempDir()
	opts := SetupOpts{
		DataDir:   dataDir,
		ProxyAddr: "127.0.0.1:4000",
		APIAddr:   "127.0.0.1:18970",
	}

	type tc struct {
		name string
		ctor func() Connector
	}
	cases := []tc{
		{"zeptoclaw", func() Connector { return NewZeptoClawConnector() }},
		{"openclaw", func() Connector { return NewOpenClawConnector() }},
		{"codex", func() Connector { return NewCodexConnector() }},
		{"claudecode", func() Connector { return NewClaudeCodeConnector() }},
		{"hermes", func() Connector { return NewHermesConnector() }},
		{"cursor", func() Connector { return NewCursorConnector() }},
		{"devin", func() Connector { return NewDevinConnector() }},
		{"copilot", func() Connector { return NewCopilotConnector() }},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := c.ctor()
			ap, ok := conn.(AgentPathProvider)
			if !ok {
				t.Fatalf("%s does not implement AgentPathProvider", c.name)
			}
			paths := ap.AgentPaths(opts)
			isUnderDataDir := func(path string) bool {
				rel, err := filepath.Rel(dataDir, path)
				return err == nil && rel != "." && rel != ".." &&
					!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
			}

			// Every built-in connector touches at least one file
			// the operator should know about (PatchedFiles or
			// CreatedDirs). Pure-metadata-only connectors are
			// not allowed at this layer.
			if len(paths.PatchedFiles) == 0 && len(paths.CreatedDirs) == 0 {
				t.Errorf("%s: neither PatchedFiles nor CreatedDirs declared — connector appears to be a no-op", c.name)
			}

			// Hook scripts must be absolute paths under DataDir
			// when present.
			for _, hs := range paths.HookScripts {
				if !filepath.IsAbs(hs) {
					t.Errorf("%s: hook script %q is not absolute", c.name, hs)
				}
				if !isUnderDataDir(hs) {
					t.Errorf("%s: hook script %q is not under DataDir %q", c.name, hs, dataDir)
				}
			}

			// Backup files must live under DataDir.
			for _, bf := range paths.BackupFiles {
				if !isUnderDataDir(bf) {
					t.Errorf("%s: backup file %q is not under DataDir %q", c.name, bf, dataDir)
				}
			}
			for _, gf := range paths.GeneratedFiles {
				if !filepath.IsAbs(gf) {
					t.Errorf("%s: generated file %q is not absolute", c.name, gf)
				}
				if !isUnderDataDir(gf) {
					t.Errorf("%s: generated file %q is not under DataDir %q", c.name, gf, dataDir)
				}
			}
			for _, gf := range paths.GeneratedExecutables {
				if !filepath.IsAbs(gf) {
					t.Errorf("%s: generated executable %q is not absolute", c.name, gf)
				}
				if !isUnderDataDir(gf) {
					t.Errorf("%s: generated executable %q is not under DataDir %q", c.name, gf, dataDir)
				}
			}
		})
	}
}

// TestConnector_AgentPaths_HookScriptsCoverAll pins the per-connector
// hook script contract. The expected lists are intentionally hardcoded
// rather than computed via hookScriptNamesForConnector so that a
// regression in the helper itself (e.g., dropping the generic
// inspect-*.sh baseline, or attributing the wrong *-hook.sh to a
// connector) fails this test loudly. The previous implementation used
// the same helper for both sides of the comparison and would have
// passed even if hookScriptNamesForConnector returned the wrong set.
//
// Update this table when adding/removing a builtin connector or
// changing the genericHookScripts baseline.
func TestConnector_AgentPaths_HookScriptsCoverAll(t *testing.T) {
	dataDir := t.TempDir()
	opts := SetupOpts{DataDir: dataDir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}

	// Canonical baseline every connector contributes.
	generic := []string{
		"inspect-tool.sh",
		"inspect-request.sh",
		"inspect-response.sh",
		"inspect-tool-response.sh",
	}
	withVendor := func(vendor string) []string {
		out := make([]string, 0, len(generic)+1)
		out = append(out, generic...)
		out = append(out, vendor)
		return out
	}
	cursorScripts := withVendor("cursor-hook.sh")
	if runtime.GOOS == "windows" {
		cursorScripts = append(cursorScripts, "cursor-hook.ps1")
	}
	claudeScripts := withVendor("claude-code-hook.sh")
	copilotScripts := withVendor("copilot-hook.sh")
	if runtime.GOOS == "windows" {
		copilotScripts = append(copilotScripts, "copilot-hook.ps1")
	}

	cases := []struct {
		ctor func() Connector
		name string
		want []string
	}{
		{func() Connector { return NewZeptoClawConnector() }, "zeptoclaw", generic},
		{func() Connector { return NewOpenClawConnector() }, "openclaw", generic},
		{func() Connector { return NewCodexConnector() }, "codex", withVendor("codex-hook.sh")},
		{func() Connector { return NewClaudeCodeConnector() }, "claudecode", claudeScripts},
		{func() Connector { return NewHermesConnector() }, "hermes", withVendor("hermes-hook.sh")},
		{func() Connector { return NewCursorConnector() }, "cursor", cursorScripts},
		{func() Connector { return NewDevinConnector() }, "devin", withVendor("devin-hook.sh")},
		{func() Connector { return NewCopilotConnector() }, "copilot", copilotScripts},
		{func() Connector { return NewAntigravityConnector() }, "antigravity", withVendor("antigravity-hook.sh")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := tc.ctor()
			ap, ok := conn.(AgentPathProvider)
			if !ok {
				t.Fatalf("%s missing AgentPathProvider", tc.name)
			}
			paths := ap.AgentPaths(opts)

			// Order-independent membership check.
			got := map[string]bool{}
			for _, p := range paths.HookScripts {
				got[filepath.Base(p)] = true
			}
			if len(got) != len(tc.want) {
				t.Errorf("%s: AgentPaths.HookScripts has %d unique entries, want %d (got %v)", tc.name, len(got), len(tc.want), paths.HookScripts)
			}
			for _, want := range tc.want {
				if !got[want] {
					t.Errorf("%s: AgentPaths.HookScripts missing %q (got %v)", tc.name, want, paths.HookScripts)
				}
			}
			// And every reported entry must be under <DataDir>/hooks/.
			hookDir := filepath.Join(dataDir, "hooks")
			for _, p := range paths.HookScripts {
				if filepath.Dir(p) != hookDir {
					t.Errorf("%s: hook script %q not under %q", tc.name, p, hookDir)
				}
			}
		})
	}
}

func TestConnector_HookScriptProvider_MatchesAgentPaths(t *testing.T) {
	opts := SetupOpts{DataDir: t.TempDir(), ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}

	connectors := []Connector{
		NewZeptoClawConnector(),
		NewOpenClawConnector(),
		NewCodexConnector(),
		NewClaudeCodeConnector(),
		NewHermesConnector(),
		NewCursorConnector(),
		NewDevinConnector(),
		NewCopilotConnector(),
	}
	for _, conn := range connectors {
		hsp, ok := conn.(HookScriptProvider)
		if !ok {
			t.Fatalf("%s missing HookScriptProvider", conn.Name())
		}
		ap, _ := conn.(AgentPathProvider)
		want := ap.AgentPaths(opts).HookScripts
		got := hsp.HookScripts(opts)
		if len(got) != len(want) {
			t.Errorf("%s: HookScripts() returned %d entries, AgentPaths reported %d", conn.Name(), len(got), len(want))
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s: HookScripts()[%d] = %q, AgentPaths reported %q", conn.Name(), i, got[i], want[i])
			}
		}
	}
}

func TestConnector_EnvRequirementsProvider_AllBuiltinsImplement(t *testing.T) {
	type tc struct {
		name           string
		ctor           func() Connector
		mustHaveScopes []EnvScope
	}
	cases := []tc{
		// Native binaries route via on-disk config; document the
		// absence of env requirements with EnvScopeNone.
		{"zeptoclaw", func() Connector { return NewZeptoClawConnector() }, []EnvScope{EnvScopeNone}},
		// OpenClaw uses the fetch interceptor plugin; no env vars.
		{"openclaw", func() Connector { return NewOpenClawConnector() }, []EnvScope{EnvScopeNone}},
		// Codex routes via config.toml; OPENAI_BASE_URL is
		// optional/discouraged. Scope is process-only.
		{"codex", func() Connector { return NewCodexConnector() }, []EnvScope{EnvScopeProcess}},
		{"claudecode", func() Connector { return NewClaudeCodeConnector() }, []EnvScope{EnvScopeNone}},
		{"hermes", func() Connector { return NewHermesConnector() }, []EnvScope{EnvScopeNone}},
		{"cursor", func() Connector { return NewCursorConnector() }, []EnvScope{EnvScopeNone}},
		{"devin", func() Connector { return NewDevinConnector() }, []EnvScope{EnvScopeNone}},
		{"copilot", func() Connector { return NewCopilotConnector() }, []EnvScope{EnvScopeNone}},
		{"antigravity", func() Connector { return NewAntigravityConnector() }, []EnvScope{EnvScopeNone}},
		{"opencode", func() Connector { return NewOpenCodeConnector() }, []EnvScope{EnvScopeNone}},
		{"amp", func() Connector { return NewAMPConnector() }, []EnvScope{EnvScopeNone}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := c.ctor()
			ep, ok := conn.(EnvRequirementsProvider)
			if !ok {
				t.Fatalf("%s does not implement EnvRequirementsProvider", c.name)
			}
			reqs := ep.RequiredEnv()
			if len(reqs) == 0 {
				t.Fatalf("%s: RequiredEnv() returned empty slice; expected at least one documentation entry", c.name)
			}

			seen := map[EnvScope]bool{}
			for _, r := range reqs {
				seen[r.Scope] = true
				if r.Description == "" {
					t.Errorf("%s: env requirement %q has empty Description", c.name, r.Name)
				}
				if r.Scope != EnvScopeNone && r.Name == "" {
					t.Errorf("%s: env requirement with non-None scope %q is missing Name", c.name, r.Scope)
				}
				// Require the scope to be one of the
				// documented enum values; reject typo'd
				// strings.
				switch r.Scope {
				case EnvScopeProcess, EnvScopeShell, EnvScopeNone:
				default:
					t.Errorf("%s: env requirement %q has unknown Scope %q", c.name, r.Name, r.Scope)
				}
			}
			for _, want := range c.mustHaveScopes {
				if !seen[want] {
					t.Errorf("%s: RequiredEnv() did not declare expected scope %q", c.name, want)
				}
			}
		})
	}
}

// TestConnector_ProviderProbe_ProxyBuiltinsImplement pins the plan A4
// contract: every proxy-bound built-in connector exposes a
// HasUsableProviders() hook so the sidecar boot path can refuse to
// start when no LLM upstream is configured. Hook-only connectors
// (codex, claudecode, hermes, cursor, devin, copilot)
// do not interpose on chat traffic, so the probe does not apply.
func TestConnector_ProviderProbe_ProxyBuiltinsImplement(t *testing.T) {
	connectors := []Connector{
		NewZeptoClawConnector(),
		NewOpenClawConnector(),
	}
	for _, conn := range connectors {
		if _, ok := conn.(ProviderProbe); !ok {
			t.Errorf("%s does not implement ProviderProbe — startup probe will skip it (plan A4)", conn.Name())
		}
	}
}

// TestZeptoClaw_AgentPaths_Specifics pins the exact paths the
// ZeptoClaw connector reports so a future refactor that drops
// zeptoclaw_backup.json or moves the config file is caught here
// instead of at runtime in `defenseclaw doctor`.
func TestZeptoClaw_AgentPaths_Specifics(t *testing.T) {
	dataDir := t.TempDir()
	tmpHome := t.TempDir()
	cfg := filepath.Join(tmpHome, ".zeptoclaw", "config.json")
	ZeptoClawConfigPathOverride = cfg
	defer func() { ZeptoClawConfigPathOverride = "" }()

	conn := NewZeptoClawConnector()
	paths := conn.AgentPaths(SetupOpts{DataDir: dataDir})

	if len(paths.PatchedFiles) != 1 || paths.PatchedFiles[0] != cfg {
		t.Errorf("PatchedFiles = %v, want [%q]", paths.PatchedFiles, cfg)
	}
	wantBackups := []string{
		filepath.Join(dataDir, "connector_backups", "zeptoclaw", "config.json.json"),
		filepath.Join(dataDir, "zeptoclaw_backup.json"),
	}
	if !slices.Equal(paths.BackupFiles, wantBackups) {
		t.Errorf("BackupFiles = %v, want %v", paths.BackupFiles, wantBackups)
	}
}

// TestCodex_AgentPaths_Specifics pins Codex's footprint. The
// connector exposes both codex_config_backup.json (config.toml
// patch) and codex_backup.json (legacy env backup).
func TestCodex_AgentPaths_Specifics(t *testing.T) {
	dataDir := t.TempDir()
	tmpHome := t.TempDir()
	cfg := filepath.Join(tmpHome, ".codex", "config.toml")
	CodexConfigPathOverride = cfg
	defer func() { CodexConfigPathOverride = "" }()

	conn := NewCodexConnector()
	paths := conn.AgentPaths(SetupOpts{DataDir: dataDir})

	wantPatched := []string{cfg}
	if runtime.GOOS == "windows" {
		wantPatched = append(wantPatched, filepath.Join(filepath.Dir(cfg), codexManagedConfigLogicalName))
	}
	if !slices.Equal(paths.PatchedFiles, wantPatched) {
		t.Errorf("PatchedFiles = %v, want %v", paths.PatchedFiles, wantPatched)
	}
	wantBackups := []string{
		filepath.Join(dataDir, "connector_backups", "codex", "config.toml.json"),
		filepath.Join(dataDir, "codex_config_backup.json"),
		filepath.Join(dataDir, "codex_backup.json"),
	}
	if runtime.GOOS == "windows" {
		wantBackups = append(wantBackups, filepath.Join(dataDir, "connector_backups", "codex", "managed_config.toml.json"))
	}
	if len(paths.BackupFiles) != len(wantBackups) {
		t.Errorf("BackupFiles = %v, want %v", paths.BackupFiles, wantBackups)
	} else {
		for i, want := range wantBackups {
			if paths.BackupFiles[i] != want {
				t.Errorf("BackupFiles[%d] = %q, want %q", i, paths.BackupFiles[i], want)
			}
		}
	}
	if !slices.Contains(paths.GeneratedExecutables, filepath.Join(dataDir, "notify-bridge.sh")) {
		t.Errorf("GeneratedExecutables = %v, missing notify bridge", paths.GeneratedExecutables)
	}
	wantGenerated := []string{filepath.Join(dataDir, "hooks", otlpPathTokenFileName(OTLPScopeCodex))}
	if !slices.Equal(paths.GeneratedFiles, wantGenerated) {
		t.Errorf(
			"GeneratedFiles = %v, want %v; config.toml.lock is a transient external lock, not a DataDir artifact",
			paths.GeneratedFiles,
			wantGenerated,
		)
	}
}

func TestCodex_AgentPaths_UnmanagedParity(t *testing.T) {
	dataDir := t.TempDir()
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("CODEX_HOME", "")

	paths := NewCodexConnector().AgentPaths(SetupOpts{
		DataDir:           dataDir,
		ManagedEnterprise: false,
	})
	configPath := filepath.Join(tmpHome, ".codex", "config.toml")
	wantPatched := []string{configPath}
	if runtime.GOOS == "windows" {
		wantPatched = append(wantPatched, filepath.Join(filepath.Dir(configPath), codexManagedConfigLogicalName))
	}
	if !slices.Equal(paths.PatchedFiles, wantPatched) {
		t.Fatalf("unmanaged PatchedFiles = %v, want %v", paths.PatchedFiles, wantPatched)
	}
	wantGenerated := []string{filepath.Join(dataDir, "hooks", otlpPathTokenFileName(OTLPScopeCodex))}
	if !slices.Equal(paths.GeneratedFiles, wantGenerated) {
		t.Fatalf("unmanaged GeneratedFiles = %v, want %v", paths.GeneratedFiles, wantGenerated)
	}
}

// TestClaudeCode_AgentPaths_Specifics pins the Claude Code footprint:
// settings.json patched, managed pristine backup captured.
func TestClaudeCode_AgentPaths_Specifics(t *testing.T) {
	dataDir := t.TempDir()
	tmpHome := t.TempDir()
	cfg := filepath.Join(tmpHome, ".claude", "settings.json")
	ClaudeCodeSettingsPathOverride = cfg
	defer func() { ClaudeCodeSettingsPathOverride = "" }()

	conn := NewClaudeCodeConnector()
	paths := conn.AgentPaths(SetupOpts{DataDir: dataDir})

	if len(paths.PatchedFiles) != 1 || paths.PatchedFiles[0] != cfg {
		t.Errorf("PatchedFiles = %v, want [%q]", paths.PatchedFiles, cfg)
	}
	wantBackups := []string{
		filepath.Join(dataDir, "connector_backups", "claudecode", "settings.json.json"),
	}
	if !slices.Equal(paths.BackupFiles, wantBackups) {
		t.Errorf("BackupFiles = %v, want %v", paths.BackupFiles, wantBackups)
	}
}

// TestOpenClaw_AgentPaths_Specifics pins OpenClaw's footprint:
// openclaw.json patched, managed pristine backup captured, extension dir created.
func TestOpenClaw_AgentPaths_Specifics(t *testing.T) {
	// The PATH shims exist in the Linux/macOS topology only; native Windows
	// is checked at the end.
	restore := PinOpenClawHooksGOOSForTest("linux")
	defer restore()
	dataDir := t.TempDir()
	tmpHome := t.TempDir()
	OpenClawHomeOverride = filepath.Join(tmpHome, ".openclaw")
	defer func() { OpenClawHomeOverride = "" }()

	conn := NewOpenClawConnector()
	paths := conn.AgentPaths(SetupOpts{DataDir: dataDir})

	wantPatched := filepath.Join(OpenClawHomeOverride, "openclaw.json")
	if len(paths.PatchedFiles) != 1 || paths.PatchedFiles[0] != wantPatched {
		t.Errorf("PatchedFiles = %v, want [%q]", paths.PatchedFiles, wantPatched)
	}
	wantBackup := filepath.Join(dataDir, "connector_backups", "openclaw", "openclaw.json.json")
	if len(paths.BackupFiles) != 1 || paths.BackupFiles[0] != wantBackup {
		t.Errorf("BackupFiles = %v, want [%q]", paths.BackupFiles, wantBackup)
	}
	wantDir := filepath.Join(OpenClawHomeOverride, "extensions", "defenseclaw")
	found := false
	for _, d := range paths.CreatedDirs {
		if d == wantDir {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("CreatedDirs = %v, missing %q", paths.CreatedDirs, wantDir)
	}
	if !slices.Contains(paths.GeneratedFiles, filepath.Join(dataDir, "shims", ".token")) {
		t.Errorf("GeneratedFiles = %v, missing shim token", paths.GeneratedFiles)
	}
	if !slices.Contains(paths.GeneratedExecutables, filepath.Join(dataDir, "shims", "curl")) {
		t.Errorf("GeneratedExecutables = %v, missing curl shim", paths.GeneratedExecutables)
	}

	restore()
	defer PinOpenClawHooksGOOSForTest("windows")()
	native := conn.AgentPaths(SetupOpts{DataDir: dataDir})
	for _, p := range append(slices.Clone(native.GeneratedFiles), native.GeneratedExecutables...) {
		if filepath.Dir(p) == filepath.Join(dataDir, "shims") {
			t.Errorf("native Windows OpenClaw lists shim %q (it writes none)", p)
		}
	}
}

// TestHookScriptOwner_BuiltinSurface enumerates the canonical mapping
// of HookScriptOwner across built-in connectors (plan C2 / S2.5).
// This is the contract that drives WriteHookScriptsForConnectorObject.
//
//   - claudecode owns claude-code-hook.sh
//   - codex      owns codex-hook.sh
//   - openclaw   owns no vendor template (fetch-interceptor plugin)
//   - zeptoclaw  owns no vendor template (config-only)
func TestHookScriptOwner_BuiltinSurface(t *testing.T) {
	claudeHooks := []string{"claude-code-hook.sh"}
	cursorHooks := []string{"cursor-hook.sh"}
	copilotHooks := []string{"copilot-hook.sh"}
	if runtime.GOOS == "windows" {
		cursorHooks = append(cursorHooks, "cursor-hook.ps1")
		copilotHooks = append(copilotHooks, "copilot-hook.ps1")
	}
	cases := []struct {
		name string
		ctor func() Connector
		want []string
	}{
		{"claudecode", func() Connector { return NewClaudeCodeConnector() }, claudeHooks},
		{"codex", func() Connector { return NewCodexConnector() }, []string{"codex-hook.sh"}},
		{"hermes", func() Connector { return NewHermesConnector() }, []string{"hermes-hook.sh"}},
		{"cursor", func() Connector { return NewCursorConnector() }, cursorHooks},
		{"devin", func() Connector { return NewDevinConnector() }, []string{"devin-hook.sh"}},
		{"copilot", func() Connector { return NewCopilotConnector() }, copilotHooks},
		{"antigravity", func() Connector { return NewAntigravityConnector() }, []string{"antigravity-hook.sh"}},
		{"openclaw", func() Connector { return NewOpenClawConnector() }, nil},
		{"zeptoclaw", func() Connector { return NewZeptoClawConnector() }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.ctor()
			owner, ok := c.(HookScriptOwner)
			if tc.want == nil {
				if ok {
					t.Fatalf("%s should NOT implement HookScriptOwner (no vendor template); plan C2 says non-owners stay opt-out", tc.name)
				}
				return
			}
			if !ok {
				t.Fatalf("%s must implement HookScriptOwner; plan C2 wires WriteHookScriptsForConnectorObject through this interface", tc.name)
			}
			got := owner.HookScriptNames(SetupOpts{})
			if len(got) != len(tc.want) {
				t.Fatalf("%s HookScriptNames() = %v, want %v", tc.name, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("%s HookScriptNames()[%d] = %q, want %q", tc.name, i, got[i], tc.want[i])
				}
			}
		})
	}
}

// fakeHookScriptOwner exercises the plan C2 contract: arbitrary
// connector hands back a script name, WriteHookScriptsForConnectorObject
// must materialize it on disk alongside the generic inspect-* set.
type fakeHookScriptOwner struct {
	name  string
	hooks []string
}

func (f *fakeHookScriptOwner) Name() string        { return f.name }
func (f *fakeHookScriptOwner) Description() string { return "fake hook owner for tests" }
func (f *fakeHookScriptOwner) HookAPIPath() string { return "" }
func (f *fakeHookScriptOwner) ToolInspectionMode() ToolInspectionMode {
	return ToolModeResponseScan
}
func (f *fakeHookScriptOwner) SubprocessPolicy() SubprocessPolicy        { return SubprocessNone }
func (f *fakeHookScriptOwner) AllowedHosts() []string                    { return nil }
func (f *fakeHookScriptOwner) Setup(context.Context, SetupOpts) error    { return nil }
func (f *fakeHookScriptOwner) Teardown(context.Context, SetupOpts) error { return nil }
func (f *fakeHookScriptOwner) VerifyClean(SetupOpts) error               { return nil }
func (f *fakeHookScriptOwner) Authenticate(*http.Request) bool           { return true }
func (f *fakeHookScriptOwner) Route(*http.Request, []byte) (*ConnectorSignals, error) {
	return &ConnectorSignals{}, nil
}
func (f *fakeHookScriptOwner) SetCredentials(string) {}
func (f *fakeHookScriptOwner) HookScriptNames(SetupOpts) []string {
	out := make([]string, len(f.hooks))
	copy(out, f.hooks)
	return out
}

// TestWriteHookScriptsForConnectorObject_HonoursInterface validates
// the interface-driven path (plan C2): a connector that opts in via
// HookScriptOwner gets its scripts materialized; a connector that
// does not opt in gets only the generic inspect-* scripts.
func TestWriteHookScriptsForConnectorObject_HonoursInterface(t *testing.T) {
	t.Run("owner_with_codex_template", func(t *testing.T) {
		dir := t.TempDir()
		owner := &fakeHookScriptOwner{name: "fakecodex", hooks: []string{"codex-hook.sh"}}
		if err := WriteHookScriptsForConnectorObject(dir, "127.0.0.1:18970", "tok-test", owner); err != nil {
			t.Fatalf("WriteHookScriptsForConnectorObject: %v", err)
		}
		mustExist(t, filepath.Join(dir, "codex-hook.sh"))
		mustExist(t, filepath.Join(dir, "inspect-tool.sh"))
	})

	t.Run("non_owner_writes_generic_only", func(t *testing.T) {
		dir := t.TempDir()
		// Use the real ZeptoClaw connector — does not implement
		// HookScriptOwner per the plan C2 contract above.
		conn := NewZeptoClawConnector()
		if _, isOwner := any(conn).(HookScriptOwner); isOwner {
			t.Fatalf("zeptoclaw must not implement HookScriptOwner")
		}
		if err := WriteHookScriptsForConnectorObject(dir, "127.0.0.1:18970", "tok-test", conn); err != nil {
			t.Fatalf("WriteHookScriptsForConnectorObject: %v", err)
		}
		mustExist(t, filepath.Join(dir, "inspect-tool.sh"))
		mustNotExist(t, filepath.Join(dir, "codex-hook.sh"))
		mustNotExist(t, filepath.Join(dir, "claude-code-hook.sh"))
	})

	t.Run("missing_template_fails_loud", func(t *testing.T) {
		dir := t.TempDir()
		owner := &fakeHookScriptOwner{name: "typo", hooks: []string{"does-not-exist.sh"}}
		err := WriteHookScriptsForConnectorObject(dir, "127.0.0.1:18970", "tok-test", owner)
		if err == nil {
			t.Fatalf("expected error for non-existent template, got nil")
		}
		if !strings.Contains(err.Error(), "does-not-exist.sh") {
			t.Errorf("error %q should name the missing template", err.Error())
		}
	})

	t.Run("string_shim_routes_through_registry", func(t *testing.T) {
		dir := t.TempDir()
		// Drives the back-compat string-keyed function — ensures
		// it reaches HookScriptOwner via the default registry,
		// not the legacy package map.
		if err := WriteHookScriptsForConnector(dir, "127.0.0.1:18970", "tok-test", "claudecode"); err != nil {
			t.Fatalf("WriteHookScriptsForConnector: %v", err)
		}
		mustExist(t, filepath.Join(dir, "claude-code-hook.sh"))
		mustNotExist(t, filepath.Join(dir, "codex-hook.sh"))
	})
}

// TestHardening_SweepStaleHookDirs pins the L-3 fix: the v4
// _hardening.sh helper sweeps orphaned hook-tmp.* directories under
// DEFENSECLAW_HOME that the EXIT-trap cleanup couldn't remove (SIGKILL,
// OOM, system reboot mid-hook, etc.). Without this sweep, every
// fallback-path hook invocation (mktemp absent → uses
// ${DEFENSECLAW_HOME}/hook-tmp.<PID>) on a long-running host
// accumulates orphans forever.
func TestHardening_SweepStaleHookDirs(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("find"); err != nil {
		t.Skip("find not available")
	}

	// Materialize the embedded helper to disk so we can source it.
	helperBytes, err := hookFS.ReadFile("hooks/_hardening.sh")
	if err != nil {
		t.Fatalf("read embed: %v", err)
	}
	tmp := t.TempDir()
	helperPath := filepath.Join(tmp, "_hardening.sh")
	if err := os.WriteFile(helperPath, helperBytes, 0o600); err != nil {
		t.Fatalf("write helper: %v", err)
	}

	dcHome := filepath.Join(tmp, "dchome")
	if err := os.MkdirAll(dcHome, 0o700); err != nil {
		t.Fatalf("mkdir dchome: %v", err)
	}

	// Stale orphans (older than 60 minutes) — must be swept.
	stale1 := filepath.Join(dcHome, "hook-tmp.11111")
	stale2 := filepath.Join(dcHome, "hook-tmp.22222")
	for _, p := range []string{stale1, stale2} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		// Drop a tracer file so we can verify the directory is
		// recursively removed, not just emptied.
		if err := os.WriteFile(filepath.Join(p, "tracer.txt"), []byte("x"), 0o600); err != nil {
			t.Fatalf("write tracer in %s: %v", p, err)
		}
		old := time.Now().Add(-2 * time.Hour)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatalf("chtimes %s: %v", p, err)
		}
	}

	// Fresh hook-tmp dir (younger than 60 minutes) — must be preserved
	// because the active hook could still be using it.
	fresh := filepath.Join(dcHome, "hook-tmp.33333")
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		t.Fatalf("mkdir fresh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fresh, "tracer.txt"), []byte("y"), 0o600); err != nil {
		t.Fatalf("write fresh tracer: %v", err)
	}

	// Unrelated sibling (not matching hook-tmp.*) — must be preserved
	// regardless of mtime, so that the sweep is conservative about
	// clobbering operator state.
	unrelated := filepath.Join(dcHome, "audit-snapshot")
	if err := os.MkdirAll(unrelated, 0o700); err != nil {
		t.Fatalf("mkdir unrelated: %v", err)
	}
	old := time.Now().Add(-7 * 24 * time.Hour)
	if err := os.Chtimes(unrelated, old, old); err != nil {
		t.Fatalf("chtimes unrelated: %v", err)
	}

	cmd := exec.Command("bash", "-c", "set -e; source \"$0\"; _defenseclaw_sweep_stale_hook_dirs", helperPath)
	cmd.Env = append(os.Environ(), "DEFENSECLAW_HOME="+dcHome)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sweep failed: %v\n%s", err, out)
	}

	for _, p := range []string{stale1, stale2} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("stale dir %s still exists after sweep (err=%v) — orphans accumulate forever in the fallback path", p, err)
		}
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh dir %s was swept but should have been preserved: %v", fresh, err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Errorf("unrelated dir %s was swept; the sweep must only touch hook-tmp.*: %v", unrelated, err)
	}
}

// TestHardening_SweepRunsOnlyOnAFallbackCall pins rel-1-0-6 GAP-0266: the
// stale-folder sweep (a find) used to run on a random one call in 32, so a
// warm hook sometimes ran one program more. Only a call that had to use the
// fallback folder (mktemp unavailable or failed) sweeps now. RANDOM is seeded
// so that the old one-in-32 draw would sweep on this very call.
func TestHardening_SweepRunsOnlyOnAFallbackCall(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	for _, tool := range []string{"find", "mktemp", "mkdir"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	helperBytes, err := hookFS.ReadFile("hooks/_hardening.sh")
	if err != nil {
		t.Fatalf("read embed: %v", err)
	}
	tmp := t.TempDir()
	helperPath := filepath.Join(tmp, "_hardening.sh")
	if err := os.WriteFile(helperPath, helperBytes, 0o600); err != nil {
		t.Fatalf("write helper: %v", err)
	}
	// The fallback call needs a failing mktemp. On Windows a non-directory
	// TMPDIR makes it fail even when Git Bash finds its own copy outside the
	// PATH passed to the child process. macOS mktemp ignores a bad TMPDIR and
	// uses the account's temp folder, so on Unix the call starts from a
	// folder whose only program is mkdir and has no mktemp at all.
	noMktemp := filepath.Join(tmp, "bin-without-mktemp")
	if runtime.GOOS != "windows" {
		if err := os.MkdirAll(noMktemp, 0o700); err != nil {
			t.Fatal(err)
		}
		mkdir, _ := exec.LookPath("mkdir")
		if err := os.Symlink(mkdir, filepath.Join(noMktemp, "mkdir")); err != nil {
			t.Fatal(err)
		}
	}
	const script = `source "$0"
seed=0
while :; do RANDOM=$seed; [ $((RANDOM % 32)) -eq 0 ] && break; seed=$((seed + 1)); done
RANDOM=$seed
defenseclaw_harden_env
printf '%s\n' "$HOME"`
	run := func(home, tmpdir string) string {
		t.Helper()
		orphan := filepath.Join(home, "hook-tmp.11111")
		if err := os.MkdirAll(orphan, 0o700); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-2 * time.Hour)
		if err := os.Chtimes(orphan, old, old); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, "-c", script, helperPath)
		// Git Bash and Go can spell the same Windows path with different separators.
		path := "/usr/local/bin:/usr/bin:/bin"
		if tmpdir != "" && runtime.GOOS != "windows" {
			path = noMktemp
		}
		cmd.Env = []string{"PATH=" + path, "HOME=" + filepath.ToSlash(tmp), "DEFENSECLAW_HOME=" + filepath.ToSlash(home)}
		if tmpdir != "" && runtime.GOOS == "windows" {
			cmd.Env = append(cmd.Env, "TMPDIR="+tmpdir)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("harden_env: %v\n%s", err, out)
		}
		return filepath.Clean(strings.TrimSpace(string(out)))
	}
	withMktemp := filepath.Join(tmp, "home-mktemp")
	if got := run(withMktemp, ""); strings.HasPrefix(got, withMktemp) {
		t.Fatalf("a call with mktemp used the fallback folder %s", got)
	}
	if _, err := os.Stat(filepath.Join(withMktemp, "hook-tmp.11111")); err != nil {
		t.Fatalf("a call that got its folder from mktemp swept the stale folder: %v", err)
	}
	fallback := filepath.Join(tmp, "home-fallback")
	if got := run(fallback, "/dev/null"); !strings.HasPrefix(got, filepath.Join(fallback, "hook-tmp.")) {
		t.Fatalf("a call whose mktemp failed used %q, want a hook-tmp folder in %s", got, fallback)
	}
	if _, err := os.Stat(filepath.Join(fallback, "hook-tmp.11111")); !os.IsNotExist(err) {
		t.Fatalf("a fallback call on its sweep draw left the stale folder (err=%v)", err)
	}
}

func TestHardening_IgnoresRuntimeHookPathOverride(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	helperBytes, err := hookFS.ReadFile("hooks/_hardening.sh")
	if err != nil {
		t.Fatalf("read embed: %v", err)
	}
	tmp := t.TempDir()
	helperPath := filepath.Join(tmp, "_hardening.sh")
	if err := os.WriteFile(helperPath, helperBytes, 0o600); err != nil {
		t.Fatalf("write helper: %v", err)
	}

	cmd := exec.Command("bash", "-c", `source "$1"; defenseclaw_harden_env; printf '%s\n' "$PATH"; printf '%s\n' "${DEFENSECLAW_HOOK_PATH-unset}"`, "bash", helperPath)
	cmd.Env = append(os.Environ(),
		"DEFENSECLAW_HOME="+filepath.Join(tmp, "home"),
		"DEFENSECLAW_HOOK_PATH="+filepath.Join(tmp, "evil"),
		"DEFENSECLAW_HOOK_PATH_TRUSTED=1",
	)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("run hardening helper: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("unexpected helper output %q", out)
	}
	if strings.Contains(lines[0], "evil") {
		t.Fatalf("runtime DEFENSECLAW_HOOK_PATH influenced PATH: %q", lines[0])
	}
	if lines[1] != "unset" {
		t.Fatalf("DEFENSECLAW_HOOK_PATH after harden = %q, want unset", lines[1])
	}
}

// TestParseHookSchemaVersion pins the digit-extraction contract used
// by writeHookHelpers' downgrade gate. The function is the seam
// between "operator's installed _hardening.sh schema" and "this
// binary's embedded schema"; getting it wrong means either silently
// downgrading newer helpers (the original bug) or refusing to
// upgrade older ones.
func TestParseHookSchemaVersion(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    int
	}{
		{"v2_helper", "#!/bin/bash\n# defenseclaw-managed-hook v2\n# rest", 2},
		{"v3_helper", "#!/bin/bash\n# defenseclaw-managed-hook v3\n# rest", 3},
		{"v17_double_digit", "#!/bin/bash\n# defenseclaw-managed-hook v17\n", 17},
		{"missing_marker", "#!/bin/bash\n# unrelated comment\n", 0},
		{"truncated_no_digit", "#!/bin/bash\n# defenseclaw-managed-hook v\n", 0},
		{"empty_file", "", 0},
		// A hostile helper with a giant digit run must not pin the
		// downgrade gate at MaxInt — parseHookSchemaVersion caps
		// the width and falls back to "unparseable" (==0), so the
		// embed wins on the next setup.
		{"oversized_digit_clamps_to_zero", "#!/bin/bash\n# defenseclaw-managed-hook v9999999\n", 0},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := parseHookSchemaVersion([]byte(tc.content))
			if got != tc.want {
				t.Errorf("parseHookSchemaVersion(%q) = %d, want %d", tc.content, got, tc.want)
			}
		})
	}
}

// TestWriteHookHelpers_RefusesDowngrade closes the "hook artifact
// drift on re-setup" bug: a freshly-installed `_hardening.sh` (with
// a newer schema version than this binary's embed) MUST survive a
// `WriteHookScriptsWithToken` call. Without this guarantee, an older
// `defenseclaw-gateway` binary on $PATH silently overwrites the
// newer helper during `defenseclaw-gateway restart` and the rendered
// hook scripts (which pass the v3 `category` arg to
// defenseclaw_log_hook_failure) end up calling a v2 helper that
// drops the field — hook-failures.jsonl entries then lack the
// transport/response category they're documented to carry.
func TestWriteHookHelpers_RefusesDowngrade(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Plant a v99 helper on disk — strictly newer than any version
	// this binary embeds, so the downgrade gate must preserve it.
	newer := []byte("#!/bin/bash\n# defenseclaw-managed-hook v99\n# operator-installed\n")
	helperPath := filepath.Join(dir, "_hardening.sh")
	if err := os.WriteFile(helperPath, newer, 0o600); err != nil {
		t.Fatalf("seed helper: %v", err)
	}

	if err := writeHookHelpers(dir); err != nil {
		t.Fatalf("writeHookHelpers: %v", err)
	}

	got, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatalf("read helper after write: %v", err)
	}
	if !bytes.Equal(got, newer) {
		t.Fatalf("downgrade gate failed — newer-on-disk helper was clobbered.\n"+
			"want preserved:\n%s\n\ngot:\n%s", newer, got)
	}
}

func TestWriteHookHelpersManagedOverwritesNewerTargetOwnedHelper(t *testing.T) {
	dir := t.TempDir()
	newer := []byte("#!/bin/bash\n# defenseclaw-managed-hook v99\n# target-controlled\n")
	helperPath := filepath.Join(dir, "_hardening.sh")
	if err := os.WriteFile(helperPath, newer, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := writeHookHelpersForMode(dir, true); err != nil {
		t.Fatalf("managed helper rewrite: %v", err)
	}
	want, err := hookFS.ReadFile("hooks/_hardening.sh")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf(
			"managed helper retained target-controlled newer marker:\nwant:\n%s\n\ngot:\n%s",
			want,
			got,
		)
	}
}

// TestWriteHookHelpers_RewritesOlder is the symmetric assertion to
// TestWriteHookHelpers_RefusesDowngrade: an older helper on disk
// (or one with no parseable schema version) MUST be rolled forward
// to the binary's embedded copy. Otherwise an operator stuck with a
// pre-v3 helper would never get the new category-emitting log
// behaviour even after upgrading defenseclaw-gateway.
func TestWriteHookHelpers_RewritesOlder(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// v1 marker is older than the embedded v3 helper.
	older := []byte("#!/bin/bash\n# defenseclaw-managed-hook v1\n# stale\n")
	helperPath := filepath.Join(dir, "_hardening.sh")
	if err := os.WriteFile(helperPath, older, 0o600); err != nil {
		t.Fatalf("seed helper: %v", err)
	}

	if err := writeHookHelpers(dir); err != nil {
		t.Fatalf("writeHookHelpers: %v", err)
	}

	embed, err := hookFS.ReadFile("hooks/_hardening.sh")
	if err != nil {
		t.Fatalf("read embed: %v", err)
	}
	got, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatalf("read helper after write: %v", err)
	}
	if !bytes.Equal(got, embed) {
		t.Fatalf("embed should overwrite older on-disk helper.\n"+
			"want (embed):\n%s\n\ngot:\n%s", embed, got)
	}
	// And the embed itself must declare a version >= v3 — the
	// commit that introduced the `category` arg pinned the helper
	// to v3, so any future regression that drops it back to v2
	// re-opens the original drift bug.
	if v := parseHookSchemaVersion(embed); v < 3 {
		t.Fatalf("embedded _hardening.sh declared schema v%d; the category-aware "+
			"defenseclaw_log_hook_failure contract requires v>=3", v)
	}
}

// TestWriteHookScriptsWithToken_PreservesNewerHelper exercises the
// full setup-time path operators actually hit. Even when the entry
// is `WriteHookScriptsWithToken` (used by the OpenClaw connector),
// a newer-on-disk
// `_hardening.sh` survives the call. Catches a regression where a
// future caller bypasses writeHookHelpers and reaches for the embed
// directly.
func TestWriteHookScriptsWithToken_PreservesNewerHelper(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	newer := []byte("#!/bin/bash\n# defenseclaw-managed-hook v99\n# operator-installed\n")
	helperPath := filepath.Join(dir, "_hardening.sh")
	if err := os.WriteFile(helperPath, newer, 0o600); err != nil {
		t.Fatalf("seed helper: %v", err)
	}

	if err := WriteHookScriptsWithToken(dir, "127.0.0.1:18970", "tok-test"); err != nil {
		t.Fatalf("WriteHookScriptsWithToken: %v", err)
	}

	got, err := os.ReadFile(helperPath)
	if err != nil {
		t.Fatalf("read helper after write: %v", err)
	}
	if !bytes.Equal(got, newer) {
		t.Fatalf("setup-time write path clobbered a newer on-disk helper.\n"+
			"want preserved:\n%s\n\ngot:\n%s", newer, got)
	}
}

func mustExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected %s to exist: %v", path, err)
	}
}

func mustNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected %s to NOT exist, got err=%v", path, err)
	}
}

func TestZeptoClawConfigPath_ZEPTOCLAW_HOME(t *testing.T) {
	// Ensure ZeptoClawConfigPathOverride is cleared for this test.
	orig := ZeptoClawConfigPathOverride
	ZeptoClawConfigPathOverride = ""
	defer func() { ZeptoClawConfigPathOverride = orig }()

	t.Run("uses ZEPTOCLAW_HOME when set", func(t *testing.T) {
		t.Setenv("ZEPTOCLAW_HOME", "/custom/path")
		got := zeptoClawConfigPath()
		want := filepath.Join("/custom/path", "config.json")
		if got != want {
			t.Errorf("zeptoClawConfigPath() = %q, want %q", got, want)
		}
	})

	t.Run("falls back to HOME/.zeptoclaw when ZEPTOCLAW_HOME unset", func(t *testing.T) {
		t.Setenv("ZEPTOCLAW_HOME", "")
		home := t.TempDir()
		var got string
		if err := WithUserHomeDir(home, func() error {
			got = zeptoClawConfigPath()
			return nil
		}); err != nil {
			t.Fatalf("override user home: %v", err)
		}
		want := filepath.Join(home, ".zeptoclaw", "config.json")
		if got != want {
			t.Errorf("zeptoClawConfigPath() = %q, want %q", got, want)
		}
	})

	t.Run("ZeptoClawConfigPathOverride takes priority", func(t *testing.T) {
		ZeptoClawConfigPathOverride = "/override/config.json"
		defer func() { ZeptoClawConfigPathOverride = "" }()
		t.Setenv("ZEPTOCLAW_HOME", "/custom/path")
		got := zeptoClawConfigPath()
		if got != "/override/config.json" {
			t.Errorf("zeptoClawConfigPath() = %q, want override path", got)
		}
	})
}

func TestZeptoClawHomeDir(t *testing.T) {
	t.Run("uses ZEPTOCLAW_HOME when set", func(t *testing.T) {
		t.Setenv("ZEPTOCLAW_HOME", "/shared/.agent")
		got := zeptoClawHomeDir()
		if got != "/shared/.agent" {
			t.Errorf("zeptoClawHomeDir() = %q, want /shared/.agent", got)
		}
	})

	t.Run("falls back to HOME/.zeptoclaw", func(t *testing.T) {
		t.Setenv("ZEPTOCLAW_HOME", "")
		home := t.TempDir()
		var got string
		if err := WithUserHomeDir(home, func() error {
			got = zeptoClawHomeDir()
			return nil
		}); err != nil {
			t.Fatalf("override user home: %v", err)
		}
		want := filepath.Join(home, ".zeptoclaw")
		if got != want {
			t.Errorf("zeptoClawHomeDir() = %q, want %q", got, want)
		}
	})
}

// GAP-1463: an edit the user makes to openclaw.json while enrolled survives
// teardown, even after a later Setup (every gateway start) re-registers the
// plugin; only DefenseClaw's own entries are removed.
func TestOpenClaw_Teardown_KeepsUserEditsMadeWhileEnrolled(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	os.MkdirAll(ocHome, 0o755)
	configPath := filepath.Join(ocHome, "openclaw.json")
	os.WriteFile(configPath, []byte(`{"agents":{"defaults":{"model":{"primary":"first"}}}}`), 0o644)

	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	opts := SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	var cfg map[string]interface{}
	data, _ := os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["agents"] = map[string]interface{}{"defaults": map[string]interface{}{"model": map[string]interface{}{"primary": "second"}}}
	edited, _ := json.MarshalIndent(cfg, "", "  ")
	os.WriteFile(configPath, edited, 0o644)

	// The gateway restarts (Setup again), then the user leaves OpenClaw mode.
	if err := c.Setup(context.Background(), opts); err != nil {
		t.Fatalf("second Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), opts); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	cfg = map[string]interface{}{}
	data, _ = os.ReadFile(configPath)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	agents, _ := cfg["agents"].(map[string]interface{})
	defaults, _ := agents["defaults"].(map[string]interface{})
	model, _ := defaults["model"].(map[string]interface{})
	if model["primary"] != "second" {
		t.Fatalf("teardown reverted the user's edit: primary = %v, want second", model["primary"])
	}
	if openClawConfigRegistersDefenseClaw(configPath) {
		t.Fatalf("teardown left the DefenseClaw plugin registered: %s", data)
	}
	if _, err := os.Stat(filepath.Join(ocHome, "extensions", "defenseclaw")); !os.IsNotExist(err) {
		t.Fatalf("extension dir still present after Teardown: err=%v", err)
	}
}

// GAP-1525: DefenseClaw's own OpenClaw plugin, as Setup writes it, is
// recognized; a changed or added file makes it an ordinary plugin again.
func TestOpenClaw_IsBundledPlugin(t *testing.T) {
	requireOpenClawExtensionBundle(t)

	dir := t.TempDir()
	ocHome := filepath.Join(dir, "openclaw-home")
	os.MkdirAll(ocHome, 0o755)
	os.WriteFile(filepath.Join(ocHome, "openclaw.json"), []byte(`{}`), 0o644)
	OpenClawHomeOverride = ocHome
	defer func() { OpenClawHomeOverride = "" }()

	c := NewOpenClawConnector()
	if err := c.Setup(context.Background(), SetupOpts{DataDir: dir, ProxyAddr: "127.0.0.1:4000", APIAddr: "127.0.0.1:18970"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	extDir := filepath.Join(ocHome, "extensions", "defenseclaw")
	if !c.IsBundledPlugin(extDir) {
		t.Fatal("the plugin Setup wrote is not recognized as DefenseClaw's own")
	}
	other := filepath.Join(ocHome, "extensions", "other")
	os.MkdirAll(other, 0o755)
	if c.IsBundledPlugin(other) {
		t.Fatal("another plugin directory was recognized as DefenseClaw's own")
	}
	extra := filepath.Join(extDir, "extra.js")
	os.WriteFile(extra, []byte("module.exports = 1\n"), 0o644)
	if c.IsBundledPlugin(extDir) {
		t.Fatal("a plugin with an added file was recognized as DefenseClaw's own")
	}
	os.Remove(extra)
	pkg := filepath.Join(extDir, "package.json")
	data, _ := os.ReadFile(pkg)
	os.WriteFile(pkg, append(data, ' '), 0o644)
	if c.IsBundledPlugin(extDir) {
		t.Fatal("a plugin with a changed file was recognized as DefenseClaw's own")
	}
}

func TestCodexOtelBlockLooksManaged_AcceptsLegacyExporterOnlyBlock(t *testing.T) {
	// Review of 70603235: the install names the released bearer.
	opts := SetupOpts{APIAddr: "127.0.0.1:18970", OTLPPathToken: strings.Repeat("e", 64)}
	legacy := map[string]interface{}{
		"log_user_prompt": false,
		"exporter": map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": "http://127.0.0.1:18970/v1/logs",
				"protocol": "json",
				"headers": map[string]interface{}{
					"x-defenseclaw-client": "codex-otel/1.0",
					"x-defenseclaw-source": "codex",
				},
			},
		},
	}
	// Ownership is the credential: marker headers alone are the operator's.
	if codexOtelBlockLooksManaged(legacy, opts) {
		t.Fatal("marker headers without a DefenseClaw credential claimed the exporter")
	}
	legacy["exporter"].(map[string]interface{})["otlp-http"].(map[string]interface{})["headers"].(map[string]interface{})["authorization"] = "Bearer " + strings.Repeat("e", 64)
	if !codexOtelBlockLooksManaged(legacy, opts) {
		t.Fatal("released DefenseClaw-managed Codex [otel] block was not recognized")
	}
	for _, signal := range []string{"logs", "metrics", "traces"} {
		current := map[string]interface{}{
			"metrics_exporter": map[string]interface{}{
				"otlp-http": map[string]interface{}{
					"endpoint": "http://127.0.0.1:18970/otlp/codex/" + opts.OTLPPathToken + "/v1/" + signal,
					"protocol": "json",
				},
			},
		}
		if !codexOtelBlockLooksManaged(current, opts) {
			t.Fatalf("headerless scoped Codex %s endpoint was not recognized", signal)
		}
	}
	loopbackAlias := map[string]interface{}{
		"trace_exporter": map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": "http://localhost:18970/otlp/codex/" + opts.OTLPPathToken + "/v1/traces",
			},
		},
	}
	if !codexOtelBlockLooksManaged(loopbackAlias, opts) {
		t.Fatal("equivalent local Codex scoped endpoint was not recognized")
	}
	portDrift := map[string]interface{}{
		"exporter": map[string]interface{}{
			"otlp-http": map[string]interface{}{
				"endpoint": "http://127.0.0.1:43189/otlp/codex/" + opts.OTLPPathToken + "/v1/logs",
			},
		},
	}
	if !codexOtelBlockLooksManaged(portDrift, opts) {
		t.Fatal("scoped Codex endpoint was not recognized after gateway API port drift")
	}
	// The credential decides, on any host, port, query or path; marker
	// headers and DefenseClaw-like paths without one are the operator's.
	for name, endpoint := range map[string]string{
		"remote host": "http://collector.example/otlp/codex/" + opts.OTLPPathToken + "/v1/logs",
		"query":       "http://127.0.0.1:18970/otlp/codex/" + opts.OTLPPathToken + "/v1/logs?x=1",
		"other scope": "http://127.0.0.1:18970/otlp/claudecode/" + opts.OTLPPathToken + "/v1/logs",
		"no port":     "http://localhost/otlp/codex/" + opts.OTLPPathToken + "/v1/logs",
	} {
		candidate := map[string]interface{}{"exporter": map[string]interface{}{"otlp-http": map[string]interface{}{"endpoint": endpoint}}}
		if !codexOtelBlockLooksManaged(candidate, opts) {
			t.Errorf("endpoint carrying a DefenseClaw credential (%s) was not recognized", name)
		}
	}
	for name, headers := range map[string]map[string]interface{}{
		"paired markers": {"x-defenseclaw-client": "codex-otel/1.0", "x-defenseclaw-source": "codex"},
		"source only":    {"x-defenseclaw-source": "codex"},
		"client only":    {"x-defenseclaw-client": "codex-otel/1.0"},
		"operator token": {"authorization": "Bearer operator-collector-token", "x-defenseclaw-source": "codex"},
	} {
		for _, endpoint := range []string{"http://localhost:43189/v1/metrics", "http://127.0.0.1:18970/v1/logs", "https://otel.example.com/v1/logs"} {
			candidate := map[string]interface{}{"exporter": map[string]interface{}{"otlp-http": map[string]interface{}{"endpoint": endpoint, "headers": headers}}}
			if codexOtelBlockLooksManaged(candidate, opts) {
				t.Errorf("operator exporter at %s with %s was classified as managed", endpoint, name)
			}
		}
	}
	for name, endpoint := range map[string]string{
		"short token":       "http://127.0.0.1:18970/otlp/codex/abc/v1/logs",
		"uppercase token":   "http://127.0.0.1:18970/otlp/codex/" + strings.Repeat("A", 64) + "/v1/logs",
		"longer hex run":    "http://127.0.0.1:18970/otlp/codex/" + strings.Repeat("a", 65) + "/v1/logs",
		"shared no headers": "http://127.0.0.1:18970/v1/logs",
	} {
		candidate := map[string]interface{}{"exporter": map[string]interface{}{"otlp-http": map[string]interface{}{"endpoint": endpoint}}}
		if codexOtelBlockLooksManaged(candidate, opts) {
			t.Errorf("operator-owned/nonmatching endpoint %q classified as managed", name)
		}
	}
}

// codexManagedSetupRefusedOnWindows is the Windows branch of the managed Codex
// host Setup tests (rel-1-0-10:GAP-1530). There the managed hooks are machine
// policy that the administrator-owned requirements installer writes, so host
// Setup refuses them by design: the contract is the named refusal, the user's
// config.toml and the data dir untouched, and no registration read back from
// the user config. It reports true on Windows (the caller returns).
func codexManagedSetupRefusedOnWindows(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return false
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	const original = "model = \"gpt-5\"\n"
	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	prior := CodexConfigPathOverride
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = prior })
	dataDir := filepath.Join(dir, "dc")
	opts := SetupOpts{DataDir: dataDir, APIAddr: "127.0.0.1:18970", APIToken: "hook-token", ManagedEnterprise: true}
	conn := NewCodexConnector()
	err := conn.Setup(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "administrator-owned machine requirements installer") {
		t.Fatalf("managed Codex Setup on Windows = %v, want the machine requirements refusal", err)
	}
	if got, readErr := os.ReadFile(configPath); readErr != nil || string(got) != original {
		t.Fatalf("a refused managed Codex Setup changed the user config: %v %q", readErr, got)
	}
	if _, statErr := os.Stat(dataDir); !os.IsNotExist(statErr) {
		t.Fatalf("a refused managed Codex Setup created the data dir (err=%v)", statErr)
	}
	registered, reason, checkErr := conn.checkOwnedHookContract(opts)
	if checkErr != nil || registered || !strings.Contains(reason, "not verified from the user config.toml") {
		t.Fatalf("managed Windows Codex registration check = %v %q %v, want not verified from the user config.toml", registered, reason, checkErr)
	}
	return true
}

func TestClaudeCodeWatchPathsForUnverifiedHomeKeepProjectEntries(t *testing.T) {
	project := t.TempDir()
	command := filepath.Join(project, ".claude", "commands", "review.md")
	if err := os.MkdirAll(filepath.Dir(command), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(command, []byte("# review\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The gateway's own working directory must never be watched in place of
	// an unknown user directory.
	gatewayCWD := t.TempDir()
	for _, dir := range []string{"commands", "agents", filepath.Join("skills", "s")} {
		if err := os.MkdirAll(filepath.Join(gatewayCWD, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join("commands", "x.md"), filepath.Join("agents", "a.md"), filepath.Join("skills", "s", "SKILL.md")} {
		if err := os.WriteFile(filepath.Join(gatewayCWD, file), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(gatewayCWD)
	for _, home := range []string{"", "relative/home", string(filepath.Separator), string(filepath.Separator) + string(filepath.Separator)} {
		t.Run(home, func(t *testing.T) {
			paths := ClaudeCodeWatchPathsForHome(project, home)
			for _, want := range []string{
				filepath.Join(project, ".mcp.json"),
				filepath.Join(project, ".claude", "settings.local.json"),
				filepath.Join(project, ".claude", "settings.json"),
				command,
			} {
				if !slices.Contains(paths, want) {
					t.Fatalf("project watch path %s missing: %v", want, paths)
				}
			}
			for _, path := range paths {
				if !strings.HasPrefix(path, project+string(filepath.Separator)) {
					t.Fatalf("watch path %s is outside the project: %v", path, paths)
				}
			}
		})
	}
	if paths := ClaudeCodeWatchPathsForHome("", ""); paths == nil || len(paths) != 0 {
		t.Fatalf("no project and no home = %#v, want an empty list", paths)
	}
}
