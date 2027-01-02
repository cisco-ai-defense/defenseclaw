// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func scriptBodiesPayload(t *testing.T, cwd, command string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": cwd,
		"tool_input": map[string]string{"command": command},
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// scriptBodiesDir is a folder with no link in its path, spelled as effects
// places it (lower case on Windows), so the keys the tests expect are the ones
// the gateway looks up.
func scriptBodiesDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return strings.ToLower(dir)
	}
	return dir
}

func writeScriptBody(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func resolveScriptBodies(t *testing.T, cwd, command string) map[string]string {
	t.Helper()
	return ResolveConnectorScriptBodies("claudecode", "", "PreToolUse", scriptBodiesPayload(t, cwd, command))
}

// Each language is read from a plain 0600 file with no interpreter line.
func TestResolveConnectorScriptBodiesReadsEachLanguage(t *testing.T) {
	for name, command := range map[string]string{
		"a.py": "python3 a.py", "a.js": "node a.js", "a.ts": "npx tsx a.ts", "a.tsx": "npx tsx a.tsx",
		"a.rb": "ruby a.rb", "a.pl": "perl a.pl", "a.ps1": "pwsh -NoProfile -File a.ps1",
	} {
		t.Run(name, func(t *testing.T) {
			dir := scriptBodiesDir(t)
			path := writeScriptBody(t, dir, name, "body of "+name+"\n")
			want := map[string]string{path: "body of " + name + "\n"}
			if got := resolveScriptBodies(t, dir, command); !maps.Equal(got, want) {
				t.Fatalf("%s: got %q, want %q", command, got, want)
			}
		})
	}
}

func TestResolveConnectorScriptBodiesLeavesOut(t *testing.T) {
	dir := scriptBodiesDir(t)
	writeScriptBody(t, dir, "ok.py", "x = 1\n")
	writeScriptBody(t, dir, "nul.py", "x = 1\x00\n")
	writeScriptBody(t, dir, "empty.py", "")
	writeScriptBody(t, dir, "big.py", strings.Repeat("#", MaxScriptBodyBytes+1))
	writeScriptBody(t, dir, "run.sh", "echo hi\n")
	if err := os.Mkdir(filepath.Join(dir, "pkg.py"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"ssh host python3 ok.py",              // another host's file
		"echo 'y = 2' > ok.py; python3 ok.py", // the gateway has this text
		"python3 nul.py", "python3 empty.py", "python3 big.py", "python3 pkg.py", "python3 missing.py",
		"bash run.sh", "cat ok.py", "python3 -c 'x = 1'", "echo hi",
	} {
		if got := resolveScriptBodies(t, dir, command); got != nil {
			t.Errorf("%s: forwarded %d files", command, len(got))
		}
	}
	// The size bound is inclusive.
	path := writeScriptBody(t, dir, "max.py", strings.Repeat("#", MaxScriptBodyBytes))
	if got := resolveScriptBodies(t, dir, "python3 max.py"); len(got[path]) != MaxScriptBodyBytes {
		t.Errorf("a script of exactly the bound was not forwarded: %d bytes", len(got[path]))
	}
}

func TestResolveConnectorScriptBodiesRefusesALinkedFile(t *testing.T) {
	dir := scriptBodiesDir(t)
	sub := filepath.Join(dir, "real")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	writeScriptBody(t, sub, "ok.py", "x = 1\n")
	if err := os.Symlink(filepath.Join(sub, "ok.py"), filepath.Join(dir, "link.py")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if got := resolveScriptBodies(t, dir, "python3 link.py"); got != nil {
		t.Fatal("a linked script was forwarded")
	}
	// A linked folder is not a linked script: /tmp is one on macOS.
	if err := os.Symlink(sub, filepath.Join(dir, "tmp")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tmp", "ok.py")
	if got := resolveScriptBodies(t, dir, "python3 tmp/ok.py"); got[path] != "x = 1\n" {
		t.Fatalf("a script below a linked folder: got %q", got)
	}
}

func TestResolveConnectorScriptBodiesCaps(t *testing.T) {
	dir := scriptBodiesDir(t)
	for _, name := range []string{"a.py", "b.py", "c.py"} {
		writeScriptBody(t, dir, name, "x = 1\n")
	}
	got := resolveScriptBodies(t, dir, "python3 a.py; python3 a.py; python3 b.py; python3 c.py")
	if len(got) != MaxScriptBodyFiles || got[filepath.Join(dir, "a.py")] == "" || got[filepath.Join(dir, "b.py")] == "" {
		t.Fatalf("file cap: %d files", len(got))
	}
	// 60 KiB + 60 KiB is past the 96 KiB aggregate; a later small one fits.
	writeScriptBody(t, dir, "big1.py", strings.Repeat("#", 60<<10))
	writeScriptBody(t, dir, "big2.py", strings.Repeat("#", 60<<10))
	got = resolveScriptBodies(t, dir, "python3 big1.py; python3 big2.py; python3 a.py")
	if len(got) != 2 || got[filepath.Join(dir, "big1.py")] == "" || got[filepath.Join(dir, "a.py")] == "" {
		t.Fatalf("aggregate cap: %d files", len(got))
	}
	// A script whose JSON escapes pass the header bound does not take the one
	// before it along.
	writeScriptBody(t, dir, "esc.py", strings.Repeat("\x01", 60<<10))
	got = resolveScriptBodies(t, dir, "python3 a.py; python3 esc.py")
	if len(got) != 1 || got[filepath.Join(dir, "a.py")] == "" {
		t.Fatalf("header bound: %d files", len(got))
	}
	if _, ok := EncodeScriptBodies(got); !ok {
		t.Fatal("the resolved bodies do not encode")
	}
}

// The call and its folder are read from each connector's own body.
func TestResolveConnectorScriptBodiesReadsTheConnectorsCall(t *testing.T) {
	dir := scriptBodiesDir(t)
	path := writeScriptBody(t, dir, "a.py", "x = 1\n")
	other := scriptBodiesDir(t)
	for name, tc := range map[string]struct {
		connector, event string
		body             map[string]any
		want             bool
	}{
		"codex workdir": {"codex", "PreToolUse", map[string]any{"cwd": other, "tool_name": "exec_command",
			"tool_input": map[string]string{"cmd": "python3 a.py", "workdir": dir}}, true},
		"copilot": {"copilot", "preToolUse", map[string]any{"cwd": dir, "toolName": "bash",
			"toolArgs": `{"command":"python3 a.py"}`}, true},
		"copilot parallel calls": {"copilot", "preToolUse", map[string]any{"cwd": dir, "toolCalls": []any{
			map[string]any{"id": "1", "name": "bash", "args": `{"command":"ls"}`},
			map[string]any{"id": "2", "name": "bash", "args": `{"command":"python3 a.py"}`}}}, true},
		"conflicting arguments": {"claudecode", "PreToolUse", map[string]any{"cwd": dir, "tool_name": "Bash",
			"tool_input": map[string]string{"command": "python3 a.py"}, "args": map[string]string{"command": "ls"}}, false},
		"no command": {"claudecode", "UserPromptSubmit", map[string]any{"cwd": dir, "prompt": "python3 a.py"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" && tc.connector == "copilot" {
				t.Skip("the Copilot bash tool is not a Windows shell")
			}
			payload, err := json.Marshal(tc.body)
			if err != nil {
				t.Fatal(err)
			}
			got := ResolveConnectorScriptBodies(tc.connector, "", tc.event, payload)
			if (got[path] == "x = 1\n") != tc.want || !tc.want && got != nil {
				t.Fatalf("got %q, want the script: %v", got, tc.want)
			}
		})
	}
	if ResolveConnectorScriptBodies("claudecode", "", "PreToolUse", []byte("{")) != nil {
		t.Fatal("a malformed body named a script")
	}
}

func TestScriptBodiesRoundTrip(t *testing.T) {
	bodies := map[string]string{"/w/a.py": "print(\"<&>\")\n\té\n", "/w/b.js": "1\n"}
	header, ok := EncodeScriptBodies(bodies)
	if !ok || strings.ContainsAny(header, "=+/\r\n") {
		t.Fatalf("encode: ok=%v", ok)
	}
	if got := DecodeScriptBodies(header); !maps.Equal(got, bodies) {
		t.Fatalf("round trip: %q", got)
	}
	// The worst ordinary case: both caps used in full.
	full := map[string]string{"/w/a.py": strings.Repeat("#", 64<<10), "/w/b.py": strings.Repeat("#", 32<<10)}
	if header, ok = EncodeScriptBodies(full); !ok || !maps.Equal(DecodeScriptBodies(header), full) {
		t.Fatal("bodies at the raw caps do not round trip")
	}
}

func TestScriptBodiesRefuseMalformed(t *testing.T) {
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	big := strings.Repeat("#", 50<<10)
	for name, header := range map[string]string{
		"empty": "", "not base64": "!!!", "padded": "e30=", "not json": base64.RawURLEncoding.EncodeToString([]byte("{")),
		"null": encode(nil), "no files": encode(map[string]string{}), "a list": encode([]string{"a"}),
		"a number": encode(map[string]int{"/a": 1}), "empty path": encode(map[string]string{"": "x"}),
		"three files": encode(map[string]string{"/a": "1", "/b": "2", "/c": "3"}),
		"large file":  encode(map[string]string{"/a": strings.Repeat("#", MaxScriptBodyBytes+1)}),
		"large total": encode(map[string]string{"/a": big, "/b": big}),
		"nul body":    encode(map[string]string{"/a": "x\x00"}), "nul path": encode(map[string]string{"/a\x00": "x"}),
		"large header": strings.Repeat("A", MaxScriptBodiesHeaderBytes+1),
	} {
		if got := DecodeScriptBodies(header); got != nil {
			t.Errorf("%s: decoded %d files", name, len(got))
		}
	}
	for name, bodies := range map[string]map[string]string{
		"nil": nil, "empty path": {"": "x"}, "large file": {"/a": strings.Repeat("#", MaxScriptBodyBytes+1)},
		"large total": {"/a": big, "/b": big}, "escapes past the header bound": {"/a": strings.Repeat("\x01", 60<<10)},
	} {
		if header, ok := EncodeScriptBodies(bodies); ok || header != "" {
			t.Errorf("%s: encoded", name)
		}
	}
}

func TestResolveConnectorScriptBodiesOneHopImports(t *testing.T) {
	// Python 1-hop import: forwards root + 1st hop, never 2nd hop.
	dir := scriptBodiesDir(t)
	a := writeScriptBody(t, dir, "a.py", "from .b import run\n")
	b := writeScriptBody(t, dir, "b.py", "import c\n")
	writeScriptBody(t, dir, "c.py", "x = 3\n")
	want := map[string]string{a: "from .b import run\n", b: "import c\n"}
	if got := resolveScriptBodies(t, dir, "python3 a.py"); !maps.Equal(got, want) {
		t.Fatalf("python 1-hop: got %q, want %q", got, want)
	}

	// JS extensionless import picks helper.ts when helper.js is absent.
	jsDir := scriptBodiesDir(t)
	app := writeScriptBody(t, jsDir, "app.js", "const h = require('./helper');\n")
	helper := writeScriptBody(t, jsDir, "helper.ts", "export const x = 1;\n")
	if got := resolveScriptBodies(t, jsDir, "node app.js"); !maps.Equal(got, map[string]string{app: "const h = require('./helper');\n", helper: "export const x = 1;\n"}) {
		t.Fatalf("js->ts 1-hop: got %q", got)
	}

	// Symlinked imported file and escaping symlinked subdir are refused.
	symDir := scriptBodiesDir(t)
	outside := scriptBodiesDir(t)
	secret := writeScriptBody(t, outside, "secret.py", "SECRET\n")
	main := writeScriptBody(t, symDir, "main.py", "import linkmod\nfrom .sub.secret import x\n")
	if err := os.Symlink(secret, filepath.Join(symDir, "linkmod.py")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(symDir, "sub")); err != nil {
		t.Fatal(err)
	}
	if got := resolveScriptBodies(t, symDir, "python3 main.py"); !maps.Equal(got, map[string]string{main: "import linkmod\nfrom .sub.secret import x\n"}) {
		t.Fatalf("symlink import must not be forwarded: got %q", got)
	}

	// Aggregate 96 KiB cap blocks an oversized 1-hop import while keeping root.
	capDir := scriptBodiesDir(t)
	bigRootBody := "import bighelp\n" + strings.Repeat("#", 60<<10)
	bigRoot := writeScriptBody(t, capDir, "root.py", bigRootBody)
	writeScriptBody(t, capDir, "bighelp.py", strings.Repeat("#", 50<<10))
	if got := resolveScriptBodies(t, capDir, "python3 root.py"); !maps.Equal(got, map[string]string{bigRoot: bigRootBody}) {
		t.Fatalf("aggregate cap on 1-hop import: got %d files", len(got))
	}

	// Misc interpreters (php, lua, Rscript, awk -f) forward script bodies too.
	for name, command := range map[string]string{
		"a.php": "php a.php", "a.lua": "lua a.lua", "a.R": "Rscript a.R", "a.awk": "awk -f a.awk data.txt",
	} {
		t.Run(name, func(t *testing.T) {
			d := scriptBodiesDir(t)
			p := writeScriptBody(t, d, name, "body of "+name+"\n")
			wantKey := p
			if runtime.GOOS == "windows" {
				wantKey = strings.ToLower(p)
			}
			if got := resolveScriptBodies(t, d, command); !maps.Equal(got, map[string]string{wantKey: "body of " + name + "\n"}) {
				t.Fatalf("%s: got %q", command, got)
			}
		})
	}
}
