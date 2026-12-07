// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connector

import (
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/defenseclaw/defenseclaw/internal/sandboxruntime"
)

func TestBoxSandboxHookLayoutUsesItsAgentTree(t *testing.T) {
	root := "/sandbox-box/bx-0123456789ab"
	layout := &SandboxRenderLayout{
		HookDir: path.Join(root, "agent/bin/hooks"), HomeDir: path.Join(root, "agent/home"),
		HookLogDir: path.Join(root, "agent/hook-failures"), Workspace: "/work/project",
	}
	for _, tc := range []struct{ name, version string }{{"claudecode", "2.1.156"}, {"codex", "0.146.0"}} {
		t.Run(tc.name, func(t *testing.T) {
			rt, err := resolveSandboxTarget(tc.name, SandboxRenderTarget{Ingress: &SandboxIngress{
				Runtime: sandboxruntime.Box, Port: 18971}, AgentVersion: tc.version, Layout: layout})
			if err != nil {
				t.Fatal(err)
			}
			files, err := renderSandboxHookFiles(tc.name, rt)
			if err != nil {
				t.Fatal(err)
			}
			if len(files) == 0 || rt.opts.DataDir != path.Dir(layout.HookDir) {
				t.Fatal("Box hook layout was not passed to the shared renderer")
			}
			for _, file := range files {
				if !strings.HasPrefix(file.Path, layout.HookDir+"/") ||
					strings.Contains(string(file.Data), SandboxLibDir) ||
					file.Mode == 0o755 && sandboxHookHostOnlyReference(file.Data) != "" {
					t.Fatalf("Box hook escaped its layout: %s", file.Path)
				}
			}
			if _, err := finalizeSandboxArtifactsFor(rt, SandboxArtifacts{Files: []SandboxFile{{
				Path: path.Join(layout.HomeDir, ".test"), Owner: SandboxOwnerUser, Mode: 0o600,
			}}}); err != nil {
				t.Fatal(err)
			}
			if _, err := finalizeSandboxArtifactsFor(rt, SandboxArtifacts{Files: []SandboxFile{{
				Path: path.Join(root, "other"), Owner: SandboxOwnerUser, Mode: 0o600,
			}}}); err == nil {
				t.Fatal("a user file outside Box HOME was accepted")
			}
		})
	}
}

func TestBoxManagedSettingsPinTheSharedHookMatrix(t *testing.T) {
	layout := &SandboxRenderLayout{HookDir: "/box/bx-0123456789ab/agent/bin/hooks",
		HomeDir: "/box/bx-0123456789ab/agent/home", HookLogDir: "/box/bx-0123456789ab/agent/hook-failures",
		Workspace: "/work/project"}
	ingress := &SandboxIngress{Runtime: sandboxruntime.Box, Port: 18971}
	claude, err := (&ClaudeCodeConnector{}).SandboxArtifacts(SandboxRenderTarget{Ingress: ingress,
		AgentVersion: "2.1.156", Layout: layout})
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(sandboxFile(t, claude, path.Join(layout.HomeDir, ".claude/settings.json")).Data, &settings); err != nil {
		t.Fatal(err)
	}
	if _, present := settings["hooks"]; present {
		t.Fatal("Claude Code Box left enforcing hooks in writable user settings")
	}
	var managedClaude map[string]interface{}
	if err := json.Unmarshal(sandboxFile(t, claude, ClaudeCodeSandboxDropInPath).Data, &managedClaude); err != nil {
		t.Fatal(err)
	}
	if managedClaude["allowManagedHooksOnly"] != true || managedClaude["hooks"] == nil ||
		claude.Env["CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG"] != "1" {
		t.Fatal("Claude Code Box managed hooks are not exclusive")
	}
	if managedClaude["allowManagedMcpServersOnly"] != true {
		t.Fatal("Claude Code Box allowed user or project MCP servers")
	}
	allowed, ok := managedClaude["allowedMcpServers"].([]interface{})
	if !ok || len(allowed) != 0 {
		t.Fatal("Claude Code Box managed MCP allowlist was not empty")
	}
	var managedMCP map[string]interface{}
	if err := json.Unmarshal(sandboxFile(t, claude, ClaudeCodeSandboxManagedMCPPath).Data, &managedMCP); err != nil {
		t.Fatal(err)
	}
	servers, ok := managedMCP["mcpServers"].(map[string]interface{})
	if !ok || len(servers) != 0 {
		t.Fatal("Claude Code Box managed MCP file allowed a server")
	}
	codex, err := (&CodexConnector{}).SandboxArtifacts(SandboxRenderTarget{Ingress: ingress,
		AgentVersion: "0.146.0", Layout: layout})
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]interface{}
	if err := toml.Unmarshal(sandboxFile(t, codex, path.Join(layout.HomeDir, ".codex/config.toml")).Data, &config); err != nil {
		t.Fatal(err)
	}
	if _, present := config["hooks"]; present {
		t.Fatal("Codex Box left enforcing hooks in writable user config")
	}
	var managedCodex map[string]interface{}
	if err := toml.Unmarshal(sandboxFile(t, codex, CodexSandboxManagedConfigPath).Data, &managedCodex); err != nil {
		t.Fatal(err)
	}
	if managedCodex["sandbox_mode"] != "danger-full-access" {
		t.Fatal("Codex attempted a nested sandbox")
	}
	var requirements map[string]interface{}
	if err := toml.Unmarshal(sandboxFile(t, codex, CodexSandboxRequirementsPath).Data, &requirements); err != nil {
		t.Fatal(err)
	}
	hooks, ok := requirements["hooks"].(map[string]interface{})
	if !ok || requirements["allow_managed_hooks_only"] != true || hooks["managed_dir"] != layout.HookDir {
		t.Fatal("Codex Box requirements do not enforce the managed hook matrix")
	}
	allowedCodex, ok := requirements["mcp_servers"].(map[string]interface{})
	if !ok || len(allowedCodex) != 0 {
		t.Fatal("Codex Box requirements allowed user or project MCP servers")
	}
	for _, file := range codex.Files {
		if strings.HasSuffix(file.Path, "/hooks.json") {
			t.Fatal("Codex Box wrote the retired hook file")
		}
	}
	if got := sandboxFile(t, claude, path.Join(claude.Env["CLAUDE_CONFIG_DIR"], ".claude.json")); len(got.Data) == 0 {
		t.Fatal("Claude Code Box preseed was not placed in its config directory")
	}
}

func TestBoxCodexRequirementsRejectUnrestrictedMCP(t *testing.T) {
	layout := &SandboxRenderLayout{HookDir: "/box/bx-0123456789ab/agent/bin/hooks",
		HomeDir: "/box/bx-0123456789ab/agent/home", HookLogDir: "/box/bx-0123456789ab/agent/hook-failures",
		Workspace: "/work/project"}
	target := SandboxRenderTarget{Ingress: &SandboxIngress{Runtime: sandboxruntime.Box, Port: 18971},
		AgentVersion: "0.146.0", Layout: layout}
	rt, err := resolveSandboxTarget("codex", target)
	if err != nil {
		t.Fatal(err)
	}
	artifacts, err := (&CodexConnector{}).SandboxArtifacts(target)
	if err != nil {
		t.Fatal(err)
	}
	requirements := sandboxFile(t, artifacts, CodexSandboxRequirementsPath).Data
	managed := sandboxFile(t, artifacts, CodexSandboxManagedConfigPath).Data
	var roundTrip map[string]interface{}
	if err := toml.Unmarshal(requirements, &roundTrip); err != nil {
		t.Fatal(err)
	}
	unchanged, err := toml.Marshal(roundTrip)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCodexSandboxPolicy(unchanged, managed, rt, sandboxruntime.Box); err != nil {
		t.Fatalf("an unchanged round trip lost the Box requirements contract: %v", err)
	}
	for _, tc := range []struct {
		name string
		mcp  interface{}
	}{
		{name: "missing", mcp: nil},
		{name: "nonempty", mcp: map[string]interface{}{"unapproved": map[string]interface{}{"command": "true"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg map[string]interface{}
			if err := toml.Unmarshal(requirements, &cfg); err != nil {
				t.Fatal(err)
			}
			if tc.mcp == nil {
				delete(cfg, "mcp_servers")
			} else {
				cfg["mcp_servers"] = tc.mcp
			}
			changed, err := toml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyCodexSandboxPolicy(changed, managed, rt, sandboxruntime.Box); err == nil ||
				!strings.Contains(err.Error(), "Box MCP allowlist is not closed") {
				t.Fatalf("Box did not refuse the changed MCP allowlist: %v", err)
			}
		})
	}
}

func TestBoxSandboxHookLayoutRefusesOverlappingPaths(t *testing.T) {
	for _, layout := range []SandboxRenderLayout{
		{HookDir: "/tmp/agent/home/hooks", HomeDir: "/tmp/agent/home", HookLogDir: "/tmp/agent/failures", Workspace: "/work"},
		{HookDir: "/tmp/agent/bin/hooks", HomeDir: "/tmp/agent/home", HookLogDir: "/tmp/agent/bin/hooks/failures", Workspace: "/work"},
		{HookDir: "/", HomeDir: "/tmp/agent/home", HookLogDir: "/tmp/agent/failures", Workspace: "/work"},
		{HookDir: "/tmp/agent/bin/hooks", HomeDir: "/tmp/agent/home", HookLogDir: "/tmp/agent/failures", Workspace: "/"},
		{HookDir: "/tmp/agent/bin", HomeDir: "/tmp/agent/home", HookLogDir: "/tmp/agent/failures", Workspace: "/work"},
		{HookDir: "relative", HomeDir: "/tmp/agent/home", HookLogDir: "/tmp/agent/failures", Workspace: "/work"},
		{HookDir: "/tmp/agent/bin/hooks", HomeDir: "/tmp/agent/$(false)", HookLogDir: "/tmp/agent/failures", Workspace: "/work"},
	} {
		if _, err := resolveSandboxTarget("codex", SandboxRenderTarget{Ingress: &SandboxIngress{
			Runtime: sandboxruntime.Box, Port: 18971}, AgentVersion: "0.146.0", Layout: &layout}); err == nil {
			t.Fatalf("unsafe Box layout accepted: %+v", layout)
		}
	}
}

func TestBoxSandboxHookLayoutRejectsUnsupportedHarnesses(t *testing.T) {
	layout := &SandboxRenderLayout{HookDir: "/box/agent/bin/hooks", HomeDir: "/box/agent/home",
		HookLogDir: "/box/agent/hook-failures", Workspace: "/work"}
	for _, name := range []string{"copilot", "kiro", "hermes", "opencode", "amp"} {
		if _, err := resolveSandboxTarget(name, SandboxRenderTarget{Ingress: &SandboxIngress{
			Runtime: sandboxruntime.Box, Port: 18971}, AgentVersion: "1.0.0", Layout: layout}); err == nil {
			t.Fatalf("unsupported Box harness %q accepted", name)
		}
	}
}
