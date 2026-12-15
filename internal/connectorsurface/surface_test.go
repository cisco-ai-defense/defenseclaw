// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connectorsurface

import (
	"os"
	"strings"
	"testing"
)

func TestClassifyAgentSurface(t *testing.T) {
	tests := []struct {
		name, conn, exe string
		env             map[string]string
		want            string
	}{
		{"claude vscode ext", "claudecode", "/home/u/.vscode/extensions/anthropic.claude-code-1.0/cli", nil, HostSurfaceExtension},
		{"claude desktop app", "claude-code", "/Applications/Claude.app/Contents/Resources/claude", nil, HostSurfaceDesktop},
		{"claude env cli", "claudecode", "", map[string]string{"CLAUDE_CODE_ENTRYPOINT": "cli"}, HostSurfaceCLI},
		{"claude env desktop", "claudecode", "", map[string]string{"CLAUDE_CODE_ENTRYPOINT": "claude-desktop"}, HostSurfaceDesktop},
		{"codex env ext", "codex", "", map[string]string{"CODEX_INTERNAL_ORIGINATOR_OVERRIDE": "codex_vscode"}, HostSurfaceExtension},
		{"cursor cli binary", "cursor", "/Applications/Cursor.app/Contents/MacOS/cursor-agent", nil, HostSurfaceCLI},
		{"cursor desktop app", "cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor", nil, HostSurfaceDesktop},
		{"antigravity cli", "antigravity", "/opt/antigravity/bin/agy", nil, HostSurfaceCLI},
		{"unclassified", "codex", "/usr/local/bin/codex", nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var getenv func(string) string
			if tc.env != nil {
				getenv = func(k string) string { return tc.env[k] }
			}
			if got := ClassifyAgentSurface(tc.conn, tc.exe, getenv); got != tc.want {
				t.Fatalf("ClassifyAgentSurface(%q, %q) = %q, want %q", tc.conn, tc.exe, got, tc.want)
			}
		})
	}
}

func TestIsCursorHookEvent(t *testing.T) {
	if !IsCursorHookEvent(strings.NewReader(`{"cursor_version":"0.48.0","hook_event_name":"beforeShellExecution","nested":{"a":[1,2,3]}}`)) {
		t.Fatal("expected Cursor hook event to match")
	}
	if IsCursorHookEvent(strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash"}`)) {
		t.Fatal("expected Claude Code hook event not to match Cursor")
	}
	if IsCursorHookEvent(strings.NewReader(`{"cursor_version":""}`)) {
		t.Fatal("expected empty cursor_version not to match")
	}
	if IsCursorHookEvent(strings.NewReader(`not json`)) {
		t.Fatal("expected malformed JSON not to match")
	}
}

func TestStdinIsPiped(t *testing.T) {
	if StdinIsPiped(nil) {
		t.Fatal("nil file must not report piped")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if !StdinIsPiped(r) {
		t.Fatal("pipe reader must report piped")
	}
}

func TestHelpersAndConstants(t *testing.T) {
	if HookSidecarMaxBytes != 64<<10 {
		t.Fatalf("HookSidecarMaxBytes = %d", HookSidecarMaxBytes)
	}
	if CopilotHookSurfaceVSCodeLocal == "" || ClaudeCodeLauncherGuardSubcommand == "" {
		t.Fatal("surface constants must be non-empty")
	}
	if pat := ClaudeDesktopEngineCaseSH(); !strings.Contains(pat, "*/claude.app/*") {
		t.Fatalf("unexpected ClaudeDesktopEngineCaseSH: %q", pat)
	}
	if !IsProxyConnector("openclaw") || !IsProxyConnector("zeptoclaw") || IsProxyConnector("claudecode") {
		t.Fatal("IsProxyConnector mismatch")
	}
	if ValidHostSurface(" DESKTOP ") != HostSurfaceDesktop || ValidHostSurface("other") != "" {
		t.Fatal("ValidHostSurface mismatch")
	}
}
