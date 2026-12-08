// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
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
