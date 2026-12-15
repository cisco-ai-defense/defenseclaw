// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

const testCMID = "c7a1e4f2-3b9d-4e8a-bf15-6d2c0a9e7b34"

// The endpoint visibility agent's published example records.
func TestIDMatchesTheEndpointVisibilityAgentExamples(t *testing.T) {
	for _, tc := range []struct{ slug, location, want string }{
		{"cursor", "/Applications/Cursor.app",
			"urn:cisco:avc:v1:cmid:c7a1e4f2-3b9d-4e8a-bf15-6d2c0a9e7b34:agent_class_id:cursor:install_location:%2FApplications%2FCursor.app"},
		{"windsurf", "/Applications/Windsurf.app",
			"urn:cisco:avc:v1:cmid:c7a1e4f2-3b9d-4e8a-bf15-6d2c0a9e7b34:agent_class_id:windsurf:install_location:%2FApplications%2FWindsurf.app"},
		{"cursor", "/Users/alice/.local/share/cursor-agent",
			"urn:cisco:avc:v1:cmid:c7a1e4f2-3b9d-4e8a-bf15-6d2c0a9e7b34:agent_class_id:cursor:install_location:%2FUsers%2Falice%2F.local%2Fshare%2Fcursor-agent"},
		{"claude-code", "/opt/homebrew/bin/claude",
			"urn:cisco:avc:v1:cmid:c7a1e4f2-3b9d-4e8a-bf15-6d2c0a9e7b34:agent_class_id:claude-code:install_location:%2Fopt%2Fhomebrew%2Fbin%2Fclaude"},
	} {
		got, ok := ID(testCMID, tc.slug, tc.location)
		if !ok || got != tc.want {
			t.Errorf("ID(%q, %q) = %q, %v; want %q", tc.slug, tc.location, got, ok, tc.want)
		}
		if !ValidID(got) {
			t.Errorf("ValidID(%q) = false", got)
		}
	}
}

// The device segment is embedded exactly as given: IDs are compared byte
// for byte, so a case change would name another install.
func TestIDKeepsTheCMIDCase(t *testing.T) {
	upper := strings.ToUpper(testCMID)
	got, ok := ID(" "+upper+" ", "cursor", "/Applications/Cursor.app")
	want := URNPrefix + upper + ":agent_class_id:cursor:install_location:%2FApplications%2FCursor.app"
	if !ok || got != want {
		t.Fatalf("ID = %q, %v; want %q", got, ok, want)
	}
	if !ValidID(got) {
		t.Fatalf("ValidID(%q) = false", got)
	}
}

func TestEncodeVectors(t *testing.T) {
	for in, want := range map[string]string{
		`C:\製品\Agent-1`:     "C%3A%5C%E8%A3%BD%E5%93%81%5CAgent-1",
		"/Applications/A B": "%2FApplications%2FA%20B",
		"a-b.c_d~e":         "a-b.c_d~e",
		"x:y/z?#%":          "x%3Ay%2Fz%3F%23%25",
	} {
		if got := Encode(in); got != want {
			t.Errorf("Encode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIDRefusesAnIncompleteIdentity(t *testing.T) {
	for _, tc := range []struct{ cmid, slug, location string }{
		{"", "cursor", "/Applications/Cursor.app"},
		{"bad:cmid", "cursor", "/Applications/Cursor.app"},
		{testCMID, "", "/Applications/Cursor.app"},
		{testCMID, "Cursor", "/Applications/Cursor.app"},
		{testCMID, "cursor", ""},
		{testCMID, "cursor", "/bad\npath"},
		{testCMID, "cursor", "/" + strings.Repeat("x", MaxIDBytes)},
	} {
		if id, ok := ID(tc.cmid, tc.slug, tc.location); ok || id != "" {
			t.Errorf("ID(%q, %q, %q) = %q, %v; want none", tc.cmid, tc.slug, tc.location, id, ok)
		}
	}
	for _, id := range []string{"", "agt-0123456789abcdef", URNPrefix + "x:agent_class_id:cursor", URNPrefix + "x:agent_class_id:cursor:install_location:/raw"} {
		if ValidID(id) {
			t.Errorf("ValidID(%q) = true", id)
		}
	}
}

func TestValidIDRejectsMalformedSegments(t *testing.T) {
	const suffix = ":agent_class_id:cursor:install_location:"
	for _, id := range []string{
		URNPrefix + suffix + "%2Fx",
		URNPrefix + "device" + suffix + "%",
		URNPrefix + "device" + suffix + "%2",
		URNPrefix + "device" + suffix + "%GG",
	} {
		if ValidID(id) {
			t.Errorf("accepted malformed ID %q", id)
		}
	}
}

func TestClassTable(t *testing.T) {
	for connector, want := range map[string]string{
		"claudecode": "claude-code", "ClaudeCode ": "claude-code", "cursor": "cursor", "copilot": "github-copilot",
		"codex": "openai-codex", "devin": "devin", "amp": "sourcegraph-amp", "antigravity": "antigravity",
		"hermes": "hermes", "kiro": "kiro", "openclaw": "openclaw", "opencode": "opencode", "zeptoclaw": "zeptoclaw",
		"windsurf": "", "openhands": "", "": "",
	} {
		if got := ClassSlug(connector); got != want {
			t.Errorf("ClassSlug(%q) = %q, want %q", connector, got, want)
		}
	}
	if got := ClassID("claude-code"); got != "urn:cisco:avc:agent-class:claude-code" {
		t.Errorf("ClassID = %q", got)
	}
	if got := ClassID("Bad Slug"); got != "" {
		t.Errorf("ClassID(invalid) = %q", got)
	}
}

// The knowledge base classes some installs as another product than the
// connector is named for.
func TestInstallClassSlug(t *testing.T) {
	for _, tc := range []struct {
		connector, location string
		typ                 Type
		want                string
	}{
		{"claudecode", "/opt/homebrew/bin/claude", TypeCLI, "claude-code"},
		{"claudecode", "/Applications/Claude.app", TypeApp, "claude-desktop"},
		{"claudecode", "/Users/alice/.vscode/extensions/anthropic.claude-code", TypeIDEExtension, "claude-code"},
		{"copilot", "/usr/local/bin/copilot", TypeCLI, "github-copilot"},
		{"copilot", "/Users/alice/.vscode/extensions/github.copilot", TypeIDEExtension, "github-copilot"},
		{"copilot", "/Users/alice/.vscode/extensions/github.copilot-chat", TypeIDEExtension, "github-copilot-chat"},
		{"copilot", `C:\Users\alice\.vscode\extensions\GitHub.copilot-chat`, TypeIDEExtension, "github-copilot-chat"},
		{"codex", "/Applications/Codex.app", TypeApp, "openai-codex"},
		{"codex", "/Users/alice/.vscode/extensions/openai.chatgpt", TypeIDEExtension, "openai-codex"},
		{"cursor", "/Applications/Cursor.app", TypeApp, "cursor"},
		{"cursor", "/Users/alice/.cursor/extensions/anysphere.cursorpyright", TypeIDEExtension, ""},
		{"kiro", "/Applications/Kiro.app", TypeApp, "kiro"},
		{"devin", "/usr/local/bin/devin", TypeCLI, "devin"},
		{"openhands", "/usr/local/bin/openhands", TypeCLI, ""},
	} {
		if got := InstallClassSlug(tc.connector, tc.location, tc.typ); got != tc.want {
			t.Errorf("InstallClassSlug(%s, %q, %s) = %q, want %q", tc.connector, tc.location, tc.typ, got, tc.want)
		}
	}
}

func TestLocationTable(t *testing.T) {
	for _, tc := range []struct {
		goos, path, want string
		typ              Type
	}{
		// A Homebrew link is kept as is, never resolved.
		{"darwin", "/opt/homebrew/bin/claude", "/opt/homebrew/bin/claude", TypeCLI},
		{"linux", "/usr/local/bin/codex", "/usr/local/bin/codex", TypeCLI},
		// macOS apps: the outermost bundle.
		{"darwin", "/Applications/Cursor.app/Contents/MacOS/Cursor", "/Applications/Cursor.app", TypeApp},
		{"darwin", "/Applications/Claude.app/Contents/Resources/app.asar.unpacked/claude-code/claude", "/Applications/Claude.app", TypeApp},
		// Version-managed layouts keep the stable root across versions.
		{"darwin", "/Users/alice/.local/share/claude/versions/2.0.1", "/Users/alice/.local/share/claude", TypeCLI},
		{"darwin", "/Users/alice/.local/share/claude/versions/2.0.2", "/Users/alice/.local/share/claude", TypeCLI},
		{"linux", "/home/bob/.local/share/cursor-agent/versions/2026.10.13-d4e5f6a/cursor-agent", "/home/bob/.local/share/cursor-agent", TypeCLI},
		// Editor extensions: the extension folder without its version.
		{"darwin", "/Users/alice/.vscode/extensions/github.copilot-chat-0.30.0/dist/copilot", "/Users/alice/.vscode/extensions/github.copilot-chat", TypeIDEExtension},
		{"darwin", "/Users/alice/.vscode/extensions/openai.chatgpt-1.2.3-darwin-arm64/bin/codex", "/Users/alice/.vscode/extensions/openai.chatgpt", TypeIDEExtension},
		{"windows", `C:\Users\alice\.vscode\extensions\anthropic.claude-code-2.0.1-win32-x64\resources\native-binary\claude.exe`, `C:\Users\alice\.vscode\extensions\anthropic.claude-code`, TypeIDEExtension},
		// Windows apps: the install folder.
		{"windows", `C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe`, `C:\Users\alice\AppData\Local\Programs\cursor`, TypeApp},
		{"windows", `C:\Program Files\Windsurf\resources\app\bin\windsurf.exe`, `C:\Program Files\Windsurf`, TypeApp},
		{"windows", `C:\Users\alice\.local\bin\claude.exe`, `C:\Users\alice\.local\bin\claude.exe`, TypeCLI},
		{"windows", `C:/製品/Agent-1`, `C:\製品\Agent-1`, TypeCLI},
	} {
		got, typ, ok := Location(tc.goos, tc.path)
		if !ok || got != tc.want || typ != tc.typ {
			t.Errorf("Location(%s, %q) = %q, %q, %v; want %q, %q", tc.goos, tc.path, got, typ, ok, tc.want, tc.typ)
		}
	}
	for _, tc := range []struct{ goos, path string }{
		{"darwin", ""}, {"darwin", "claude"}, {"windows", `claude.exe`}, {"linux", "/bin/\x00x"},
	} {
		if got, _, ok := Location(tc.goos, tc.path); ok {
			t.Errorf("Location(%s, %q) = %q; want none", tc.goos, tc.path, got)
		}
	}
	// The Windows vector of the encoding: the location is kept as found.
	location, _, _ := Location("windows", `C:\製品\Agent-1`)
	if got := Encode(location); got != "C%3A%5C%E8%A3%BD%E5%93%81%5CAgent-1" {
		t.Errorf("Encode(Location) = %q", got)
	}
}

func TestInterpreter(t *testing.T) {
	for _, tc := range []struct {
		goos, path string
		want       bool
	}{
		{"darwin", "/opt/homebrew/Cellar/node/22.1.0/bin/node", true},
		{"windows", `C:\Program Files\nodejs\node.exe`, true},
		{"linux", "/usr/bin/python3.12", true},
		{"darwin", "/opt/homebrew/bin/claude", false},
		{"darwin", "/usr/local/bin/nodemon", false},
	} {
		if got := Interpreter(tc.goos, tc.path); got != tc.want {
			t.Errorf("Interpreter(%s, %q) = %v, want %v", tc.goos, tc.path, got, tc.want)
		}
	}
}

// testToken signs claims as a PASETO v2.public token.
func testToken(t *testing.T, claims map[string]any, footer string) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(key, payload)
	token := "v2.public." + base64.RawURLEncoding.EncodeToString(append(payload, signature...))
	if footer != "" {
		token += "." + base64.RawURLEncoding.EncodeToString([]byte(footer))
	}
	return token
}

func TestCMIDFromToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   string
	}{
		{"UCID first", map[string]any{"UCID": "AAA-1", "ucid": "bbb", "cmid_ucid": "ccc"}, "AAA-1"},
		{"ucid", map[string]any{"ucid": "BBB", "cmid_ucid": "ccc"}, "BBB"},
		{"cmid_ucid", map[string]any{"cmid_ucid": "ccc", "cmidUcid": "ddd"}, "ccc"},
		{"cmidUcid", map[string]any{"cmidUcid": "DDD", "bid": "x"}, "DDD"},
		{"empty claim skipped", map[string]any{"UCID": " ", "ucid": "eee"}, "eee"},
	} {
		got, err := CMIDFromToken(testToken(t, tc.claims, `{"kid":"k1"}`))
		if err != nil || got != tc.want {
			t.Errorf("%s: CMIDFromToken = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	for name, token := range map[string]string{
		"no claim":    testToken(t, map[string]any{"bid": "x", "device_id": "y"}, ""),
		"bad claim":   testToken(t, map[string]any{"UCID": "a:b"}, ""),
		"v2.local":    "v2.local.abc",
		"bad base64":  "v2.public.!!!",
		"short":       "v2.public." + base64.RawURLEncoding.EncodeToString([]byte("{}")),
		"not json":    "v2.public." + base64.RawURLEncoding.EncodeToString(append([]byte("nope"), make([]byte, 64)...)),
		"oversized":   "v2.public." + strings.Repeat("A", maxTokenBytes),
		"opaque cmid": "opaque-token",
		"non-string":  testToken(t, map[string]any{"UCID": 42}, ""),
	} {
		if got, err := CMIDFromToken(token); err == nil || got != "" {
			t.Errorf("%s: CMIDFromToken = %q, %v; want an error", name, got, err)
		}
	}
}

func TestCMIDCacheRotation(t *testing.T) {
	var cache CMIDCache
	cache.Seed("PERSISTED")
	if got := cache.CMID(); got != "PERSISTED" {
		t.Fatalf("seeded CMID = %q", got)
	}
	first := testToken(t, map[string]any{"UCID": "dev-1"}, "")
	if got, changed := cache.Observe(first); got != "dev-1" || !changed {
		t.Fatalf("Observe(first) = %q, %v", got, changed)
	}
	if got, changed := cache.Observe(first); got != "dev-1" || changed {
		t.Fatalf("Observe(first) again = %q, %v", got, changed)
	}
	// A rotated token for the same device changes nothing.
	if got, changed := cache.Observe(testToken(t, map[string]any{"UCID": "dev-1", "exp": "later"}, "")); got != "dev-1" || changed {
		t.Fatalf("Observe(rotated) = %q, %v", got, changed)
	}
	// A token without a claim keeps the last good device.
	if got, changed := cache.Observe("v2.public.garbage"); got != "dev-1" || changed {
		t.Fatalf("Observe(malformed) = %q, %v", got, changed)
	}
	if got, changed := cache.Observe(testToken(t, map[string]any{"UCID": "dev-2"}, "")); got != "dev-2" || !changed {
		t.Fatalf("Observe(new device) = %q, %v", got, changed)
	}
	cache.Seed("other")
	if got := cache.CMID(); got != "dev-2" {
		t.Fatalf("Seed overrode a token's device: %q", got)
	}
	var none *CMIDCache
	if none.CMID() != "" {
		t.Fatal("nil cache has a CMID")
	}
}

func install(t *testing.T, connector, location string, match ...string) Install {
	t.Helper()
	_, typ, _ := Location("darwin", location)
	slug := InstallClassSlug(connector, location, typ)
	id, ok := ID(testCMID, slug, location)
	if !ok {
		t.Fatalf("no ID for %s %s", connector, location)
	}
	return Install{Connector: connector, ID: id, ClassID: ClassID(slug), Location: location, Type: typ,
		MatchLocations: append([]string{location}, match...)}
}

func TestRegistryResolution(t *testing.T) {
	var r Registry
	homebrew := install(t, "claudecode", "/opt/homebrew/bin/claude", "/opt/homebrew/Caskroom/claude-code/2.0.1/claude")
	native := install(t, "claudecode", "/Users/alice/.local/share/claude")
	cursor := install(t, "cursor", "/Applications/Cursor.app")
	if !r.Replace([]Install{homebrew, cursor}) {
		t.Fatal("first snapshot reported unchanged")
	}

	check := func(name, connector, exe string, want Result) {
		t.Helper()
		got := r.Resolve("darwin", connector, exe)
		if got != want {
			t.Errorf("%s: Resolve(%s, %q) = %+v, want %+v", name, connector, exe, got, want)
		}
	}
	classCC := ClassID("claude-code")
	check("single install, no claim", "claudecode", "", Result{Resolved, homebrew.ID, classCC, TypeCLI})
	check("single install, interpreter claim", "claudecode", "/opt/homebrew/bin/node", Result{Resolved, homebrew.ID, classCC, TypeCLI})
	check("claim of the link target", "claudecode", "/opt/homebrew/Caskroom/claude-code/2.0.1/claude", Result{Resolved, homebrew.ID, classCC, TypeCLI})
	check("claim not discovered", "claudecode", "/tmp/evil/claude", Result{Resolution: Unresolved, ClassID: classCC, Type: TypeCLI})
	check("app claim", "cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor", Result{Resolved, cursor.ID, ClassID("cursor"), TypeApp})
	check("no install yet", "codex", "/usr/local/bin/codex", Result{Resolution: Unresolved, ClassID: ClassID("openai-codex"), Type: TypeCLI})
	check("unknown class", "openhands", "/usr/local/bin/openhands", Result{Resolution: Unresolved})

	if !r.Replace([]Install{homebrew, native, cursor}) {
		t.Fatal("changed snapshot reported unchanged")
	}
	if r.Replace([]Install{cursor, native, homebrew}) {
		t.Fatal("the same snapshot in another order reported changed")
	}
	check("several installs, no claim", "claudecode", "", Result{Resolution: Ambiguous, ClassID: classCC})
	check("several installs, matching claim", "claudecode", "/Users/alice/.local/share/claude/versions/2.0.2", Result{Resolved, native.ID, classCC, TypeCLI})
	check("several installs, unknown claim", "claudecode", "/tmp/claude", Result{Resolution: Unresolved, ClassID: classCC, Type: TypeCLI})
	if got := r.IDs("claudecode"); len(got) != 2 {
		t.Fatalf("IDs = %v", got)
	}
	desktop := install(t, "claudecode", "/Applications/Claude.app")
	r.Replace([]Install{desktop})
	check("an install of another class keeps its class", "claudecode", "/Applications/Claude.app/Contents/MacOS/Claude",
		Result{Resolved, desktop.ID, ClassID("claude-desktop"), TypeApp})
	r.Replace(nil)
	check("installs gone", "claudecode", "", Result{Resolution: Unresolved, ClassID: classCC})
	var none *Registry
	if got := none.Resolve("darwin", "cursor", ""); got.Resolution != Unresolved || got.ClassID == "" {
		t.Fatalf("nil registry = %+v", got)
	}
}

func TestRegistryIsRaceFree(t *testing.T) {
	var r Registry
	installs := []Install{install(t, "cursor", "/Applications/Cursor.app")}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if g == 0 && i%20 == 0 {
					extra := install(t, "codex", fmt.Sprintf("/usr/local/bin/codex%d", i))
					r.Replace(append([]Install{extra}, installs...))
				}
				_ = r.Resolve("darwin", "cursor", fmt.Sprintf("/Applications/Cursor.app/x%d", i%600))
				_ = r.IDs("cursor")
				_ = r.Installs()
			}
		}(g)
	}
	wg.Wait()
}

func TestParseRoundTrips(t *testing.T) {
	for _, location := range []string{"/Applications/Cursor.app", `C:\製品\Agent-1`, "/Users/a b/.local/share/claude", "/x+y"} {
		id, ok := ID(strings.ToUpper(testCMID), "cursor", location)
		if !ok {
			t.Fatalf("no ID for %q", location)
		}
		cmid, slug, got, ok := Parse(id)
		if !ok || cmid != strings.ToUpper(testCMID) || slug != "cursor" || got != location {
			t.Errorf("Parse(%q) = %q, %q, %q, %v", id, cmid, slug, got, ok)
		}
	}
	for _, id := range []string{"", "urn:x", URNPrefix + "d:agent_class_id:cursor:install_location:%ZZ", URNPrefix + "d:agent_class_id:cursor:install_location:%0A"} {
		if _, _, _, ok := Parse(id); ok {
			t.Errorf("Parse(%q) accepted", id)
		}
	}
}
