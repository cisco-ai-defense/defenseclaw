// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/mcpasuser"
)

func captureMCPScannerChild(t *testing.T, s *MCPScanner, target string) (args []string, stdin []byte) {
	t.Helper()
	prior := runMCPScannerCommand
	t.Cleanup(func() { runMCPScannerCommand = prior })
	runMCPScannerCommand = func(_ context.Context, cmd *exec.Cmd) error {
		args = cmd.Args[1:]
		if cmd.Stdin != nil {
			stdin, _ = io.ReadAll(cmd.Stdin)
		}
		_, _ = io.WriteString(cmd.Stdout, `{"findings":[]}`+"\n")
		return nil
	}
	if _, err := s.Scan(context.Background(), target); err != nil {
		t.Fatalf("Scan(%q) error = %v", target, err)
	}
	return args, stdin
}

func TestMCPScannerCLISendsPluginEntryOnStdin(t *testing.T) {
	name := "plugin:tools@market:server"
	s := &MCPScanner{
		Config:    config.MCPScannerConfig{Binary: "scanner-fixture"},
		Connector: "claudecode",
		ServerEntry: &config.MCPServerEntry{
			Name:        name,
			Command:     "npx",
			Args:        []string{"-y", "@example/server"},
			Env:         map[string]string{"API_TOKEN": "entry-secret-value"},
			SourceScope: "plugin",
		},
	}
	args, stdin := captureMCPScannerChild(t, s, name)

	want := []string{"mcp", "scan", "--json", "--connector", "claudecode", "--entry-stdin", "--", name}
	if !slices.Equal(args, want) {
		t.Fatalf("args = %q, want %q", args, want)
	}
	if strings.Contains(strings.Join(args, " "), "entry-secret-value") {
		t.Fatal("entry env value appeared on the scanner command line")
	}
	var got map[string]any
	if err := json.Unmarshal(stdin, &got); err != nil {
		t.Fatalf("stdin = %q, not JSON: %v", stdin, err)
	}
	wantEntry := map[string]any{
		"name":    name,
		"command": "npx",
		"args":    []any{"-y", "@example/server"},
		"env":     map[string]any{"API_TOKEN": "entry-secret-value"},
		"cwd":     "",
	}
	if !reflect.DeepEqual(got, wantEntry) {
		t.Fatalf("stdin entry = %v, want %v", got, wantEntry)
	}
}

// The watcher names the scanner's connector only for a project server; a
// user-scoped plugin server is scanned under its entry's connector, not the
// CLI's default one.
func TestMCPScannerCLINamesAUserPluginServersConnector(t *testing.T) {
	name := "plugin:tools@market:server"
	s := &MCPScanner{
		Config: config.MCPScannerConfig{Binary: "scanner-fixture"},
		ServerEntry: &config.MCPServerEntry{
			Name:        name,
			Command:     "npx",
			Args:        []string{"-y", "@example/server"},
			Connector:   "codex",
			SourceScope: "plugin",
		},
	}
	args, _ := captureMCPScannerChild(t, s, name)
	want := []string{"mcp", "scan", "--json", "--connector", "codex", "--entry-stdin", "--", name}
	if !slices.Equal(args, want) {
		t.Fatalf("args = %q, want %q", args, want)
	}
}

// A local plugin server on a standalone gateway names no home or project, so
// its cwd is checked against the gateway's own home: one inside it is used,
// one outside it or with no home to check against is refused and the server
// starts in the scanner's folder.
func TestMCPScannerPluginServerCWDIsCheckedAgainstTheGatewayHome(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, outside := filepath.Join(base, "home"), filepath.Join(base, "outside")
	server := filepath.Join(home, ".cursor", "plugins", "local", "notes")
	for _, dir := range []string{server, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prior := mcpGatewayHomeDir
	t.Cleanup(func() { mcpGatewayHomeDir = prior })
	for _, tc := range []struct {
		name, cwd, want string
		home            func() (string, error)
	}{
		{"inside the gateway home", server, server, func() (string, error) { return home, nil }},
		{"outside the gateway home", outside, "", func() (string, error) { return home, nil }},
		{"no gateway home", server, "", func() (string, error) { return "", errors.New("no home") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mcpGatewayHomeDir = tc.home
			s := &MCPScanner{
				Config: config.MCPScannerConfig{Binary: "scanner-fixture"},
				ServerEntry: &config.MCPServerEntry{
					Name: "notes", Command: "node", Args: []string{"server.js"},
					CWD: tc.cwd, Connector: "cursor", SourceScope: "plugin",
				},
			}
			_, stdin := captureMCPScannerChild(t, s, "notes")
			var got struct {
				CWD string `json:"cwd"`
			}
			if err := json.Unmarshal(stdin, &got); err != nil {
				t.Fatalf("stdin = %q, not JSON: %v", stdin, err)
			}
			if got.CWD != tc.want {
				t.Fatalf("server starts in %q, want %q", got.CWD, tc.want)
			}
			if refused := s.workDirNote() != ""; refused != (tc.want == "") {
				t.Fatalf("folder note %q, want one only when the cwd is refused", s.workDirNote())
			}
		})
	}
}

// A server that starts as its enrolled user gets no folder from the gateway
// and never has its cwd checked against the gateway's home, even without a
// home of its own.
func TestMCPAsUserServerWithoutAHomeIgnoresTheGatewayHome(t *testing.T) {
	prior, priorRelay := mcpGatewayHomeDir, mcpAsUserRelayExecutable
	t.Cleanup(func() { mcpGatewayHomeDir, mcpAsUserRelayExecutable = prior, priorRelay })
	home := t.TempDir()
	mcpGatewayHomeDir = func() (string, error) {
		t.Error("the gateway home was consulted for an as-user server")
		return home, nil
	}
	mcpAsUserRelayExecutable = func() (string, error) { return filepath.Join(home, "defenseclaw-gateway"), nil }
	t.Setenv(mcpasuser.GatewayServiceEnv, "DefenseClawGateway")
	entry := &config.MCPServerEntry{Name: "notes", Command: "node", CWD: home, Connector: "claudecode",
		RunAsSID: "S-1-5-21-1-2-3-1001"}
	s := &MCPScanner{ServerEntry: entry}
	input, err := s.runtimeInput()
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		ServerEntry struct {
			CWD string `json:"cwd"`
		} `json:"server_entry"`
	}
	if err := json.Unmarshal(input, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ServerEntry.CWD != "" || s.workDirNote() != "" {
		t.Fatalf("as-user server cwd %q, note %q; want neither", payload.ServerEntry.CWD, s.workDirNote())
	}
	if dir := s.serverWorkDir(); dir != "" {
		t.Fatalf("serverWorkDir = %q for an as-user entry without a home, want none", dir)
	}
}

func TestMCPScannerCLIKeepsNameLookupForOtherServers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry *config.MCPServerEntry
	}{
		{"no entry", nil},
		{"connector server", &config.MCPServerEntry{Name: "local", Command: "npx", Env: map[string]string{"K": "v"}}},
		{"plugin URL server", &config.MCPServerEntry{Name: "local", URL: "https://mcp.example.com", SourceScope: "plugin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &MCPScanner{
				Config:      config.MCPScannerConfig{Binary: "scanner-fixture"},
				Connector:   "claudecode",
				ServerEntry: tc.entry,
			}
			args, stdin := captureMCPScannerChild(t, s, "local")
			if want := []string{"mcp", "scan", "--json", "--", "local"}; !slices.Equal(args, want) {
				t.Fatalf("args = %q, want %q", args, want)
			}
			if stdin != nil {
				t.Fatalf("stdin = %q, want none", stdin)
			}
		})
	}
}
