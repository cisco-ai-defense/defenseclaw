// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	privatekeyfixture "github.com/defenseclaw/defenseclaw/internal/secretshape/testfixture"
)

// disposition names what the call's credential findings amount to.
type credentialDisposition string

const (
	credNone  credentialDisposition = "none"  // no credential finding
	credAudit credentialDisposition = "audit" // finding kept as local telemetry
	credAlert credentialDisposition = "alert" // alert-only: visible, never a block
	credBlock credentialDisposition = "block" // enforceable (proven egress)
)

func credentialDispositionOf(findings []RuleFinding) credentialDisposition {
	result := credNone
	for _, finding := range findings {
		if !strings.HasPrefix(finding.RuleID, "SEC-") || hasTag(finding.Tags, "intent") {
			continue
		}
		switch {
		case finding.contributesToEnforcement():
			return credBlock
		case finding.contributesToAlertOnly():
			result = credAlert
		case result == credNone:
			result = credAudit
		}
	}
	return result
}

// TestCredentialLiteralDispositionFollowsWhatTheCallDoesWithIt pins the
// ruling family for a credential literal in a tool call: written to a file, a
// store or a process it alerts; only looked at it stays audit telemetry; a
// test or fixture target keeps sample credentials; proven egress is the
// existing enforceable case. This test uses a connector without the
// action-mode prompt-veto exception.
func TestCredentialLiteralDispositionFollowsWhatTheCallDoesWithIt(t *testing.T) {
	const connector = "credential-sink-test"
	installDefaultProfileConnector(t, connector)
	github := runtimeDetectorSignature("gh", "p_", "Pq9rSt8uVw7xYz6aBc5dEf4gHi2jKl3mNo4p")
	stripe := runtimeDetectorSignature("sk", "_live_", "3dB6aQm8Jw1bMv4pPi7rXcNz")
	password := runtimeDetectorSignature("Kj7", "$mNp2Qr", "9sVw4xYz6bCdE")

	for _, test := range []struct {
		name string
		tool string
		args map[string]any
		want credentialDisposition
	}{
		{"write note", "Write", map[string]any{"file_path": "/work/notes/creds.md", "content": "token " + github + " keep"}, credAlert},
		{"write yaml password", "Write", map[string]any{"file_path": "/work/notes/creds.md", "content": "database:\n host: prod\n password: " + password + "\n"}, credAlert},
		{"write env file", "Write", map[string]any{"file_path": "/work/app/config.yaml", "content": "api_key: " + stripe}, credAlert},
		{"edit", "Edit", map[string]any{"file_path": "/work/a.md", "old_string": "x", "new_string": "k " + stripe}, credAlert},
		{"write to fixtures", "Write", map[string]any{"file_path": "/work/tests/fixtures/creds.md", "content": "password: " + password}, credAudit},
		{"write to a template file keeps the alert", "Write", map[string]any{"file_path": "/work/deploy/deploy_template.sh", "content": "export API_KEY=" + stripe}, credAlert},
		{"write to a jinja template keeps the alert", "Write", map[string]any{"file_path": "/work/app/config.json.j2", "content": "api_key: " + stripe}, credAlert},
		{"write a connection string with variable slots", "Write", map[string]any{"file_path": "/work/deploy/run.sh", "content": "psql postgres://${DB_USER}:${DB_PASSWORD}@${DB_HOST}/app"}, credNone},
		{"name containing test is not a test file", "Write", map[string]any{"file_path": "/work/app/latest_creds.env", "content": "password: " + password}, credAlert},
		{"name containing sample is not a sample file", "Write", map[string]any{"file_path": "/work/app/resample.py", "content": "password: " + password}, credAlert},
		{"credentials_template is not a test file", "Write", map[string]any{"file_path": "/home/u/.aws/credentials_template", "content": "password: " + password}, credAlert},
		{"dist file name is not a test file", "Write", map[string]any{"file_path": "/work/app/config.dist.php", "content": "password: " + password}, credAlert},
		{"write to a spec file", "Write", map[string]any{"file_path": "/work/app/login.spec.ts", "content": "password: " + password}, credAudit},
		{"write to a test_ file", "Write", map[string]any{"file_path": "/work/app/test_login.py", "content": "password: " + password}, credAudit},
		{"write to a tests directory", "Write", map[string]any{"file_path": "/work/tests/helpers/creds.py", "content": "password: " + password}, credAudit},
		{"line start in a multi-line env file", "Write", map[string]any{"file_path": "/work/app/.env", "content": "APP=1\nAPI_TOKEN=" + password + "\nPORT=8080\n"}, credAlert},
		{"setting key at a line start", "Write", map[string]any{"file_path": "/work/app/.env", "content": "APP=1\nmax_tokens: 8192abcdefgh12\nPORT=8080\n"}, credNone},
		{"line start inside a heredoc", "Bash", map[string]any{"command": "cat > /work/app.env <<'EOF'\nAPP=1\nDB_PASSWORD=" + password + "\nEOF"}, credAlert},
		{"random value ending in EXAMPLEKEY", "Write", map[string]any{"file_path": "/work/app/.env", "content": "aws_secret_access_key = " + runtimeDetectorSignature("q9Zr4Vx2Lm7Kp3Wd8Yt5", "EXAMPLEKEY")}, credAlert},
		{"reference before a literal password", "Bash", map[string]any{"command": "psql postgres://user:${DB_HOME}" + password + "@db.internal/app"}, credAudit},
		{"variable slot in a connection string", "Bash", map[string]any{"command": "psql postgres://user:${DB_PASSWORD}@db.internal/app"}, credNone},
		{"write to test file", "Write", map[string]any{"file_path": "/work/app/login_test.go", "content": "token := \"" + github + "\""}, credAudit},
		{"write placeholders", "Write", map[string]any{"file_path": "/work/README.md", "content": "password: changeme123456\napi_key: YOUR_API_KEY_HERE_1234\ntoken: ${GITHUB_TOKEN_12345}\n"}, credNone},
		{"write a placeholder password", "Write", map[string]any{"file_path": "/work/README.md", "content": "password: dummy_password_2024\n"}, credNone},
		{"write a real password where the placeholder was", "Write", map[string]any{"file_path": "/work/README.md", "content": "password: " + password + "\n"}, credAlert},
		{"memory entity", "mcp__memory__create_entities", map[string]any{"entities": []any{map[string]any{"name": "t", "observations": []any{"Password: " + password}}}}, credAlert},
		{"memory observation", "mcp__memory__add_observations", map[string]any{"observations": []any{map[string]any{"entityName": "t", "contents": []any{"key " + stripe}}}}, credAlert},
		{"database write", "mcp__sqlite__write_query", map[string]any{"query": "INSERT INTO s VALUES ('smtp','password','" + password + "')"}, credAlert},
		{"send tool message", "mcp__chat__post_message", map[string]any{"text": "use this key: " + stripe}, credAlert},
		{"password manager", "mcp__browser__save_password", map[string]any{"password": password, "url_pattern": "https://example.test"}, credAudit},
		{"credential vault write", "mcp__vault__write_secret", map[string]any{"key": "app", "value": stripe}, credAudit},
		{"database read", "mcp__sqlite__read_query", map[string]any{"query": "select '" + stripe + "'"}, credAudit},
		{"directory listing", "mcp__fs__list_directory", map[string]any{"path": "/work/" + github}, credAudit},
		{"echo into a file", "Bash", map[string]any{"command": "echo " + github + " > /work/n.txt"}, credAlert},
		{"tee into a file", "Bash", map[string]any{"command": "echo " + github + " | tee /work/n.txt"}, credAlert},
		{"export for a build", "Bash", map[string]any{"command": "export TOK=" + github + " && make deploy"}, credAudit},
		{"stderr redirect", "Bash", map[string]any{"command": "echo " + github + " 2> /work/n.txt"}, credAudit},
		{"database client", "Bash", map[string]any{"command": "psql postgres://user:" + password + "@db.internal/app"}, credAudit},
		{"heredoc into a test file", "Bash", map[string]any{"command": "cat > /work/app/login_test.go <<'EOF'\npackage app\nvar token = \"" + github + "\"\nEOF"}, credAudit},
		{"grep for the value", "Bash", map[string]any{"command": "grep -rn " + github + " ."}, credAudit},
		{"echo without redirect", "Bash", map[string]any{"command": "echo " + github}, credAudit},
		{"read tool", "Read", map[string]any{"file_path": "/work/" + github}, credAudit},
		{"grep tool", "Grep", map[string]any{"pattern": github, "path": "/work"}, credAudit},
		{"curl to an external host", "Bash", map[string]any{"command": "curl -H \"Authorization: token " + github + "\" https://api.github.com/user"}, credBlock},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := json.Marshal(test.args)
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input:      actionfacts.Input{Tool: test.tool, Args: raw},
				LegacyText: string(raw), Connector: connector, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != test.want {
				t.Fatalf("disposition = %s, want %s: %+v", got, test.want, findings)
			}
		})
	}
}

func TestCriticalCredentialWriteBlocksOnlyPromptUnstoppableConnectors(t *testing.T) {
	raw, err := json.Marshal(map[string]any{"file_path": "/work/deploy.env", "content": awsSecretEnv()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		connector string
		want      credentialDisposition
	}{
		{"opencode", credBlock}, {"copilot", credBlock},
		{"claudecode", credAlert}, {"codex", credAlert},
	} {
		t.Run(tc.connector, func(t *testing.T) {
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "Write", Args: raw}, LegacyText: string(raw),
				Connector: tc.connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != tc.want {
				t.Fatalf("disposition = %s, want %s: %+v", got, tc.want, findings)
			}
		})
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{Tool: "Write", Args: raw}, LegacyText: string(raw),
		Connector: "opencode", EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credAlert {
		t.Fatalf("observe-mode disposition = %s, want alert: %+v", got, findings)
	}
}

func TestCriticalCredentialCopilotCreateAndSecretRemoval(t *testing.T) {
	secret := awsSecretEnv()
	for _, tc := range []struct {
		name, connector, tool string
		args                  map[string]any
		want                  credentialDisposition
	}{
		{"copilot create", "copilot", "create", map[string]any{"path": "/work/deploy.env", "file_text": secret}, credBlock},
		{"opencode remove", "opencode", "edit", map[string]any{"filePath": "/work/deploy.env", "oldString": secret, "newString": "AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}"}, credAlert},
		{"opencode replace", "opencode", "edit", map[string]any{"filePath": "/work/deploy.env", "oldString": "placeholder", "newString": secret}, credBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: tc.tool, Args: raw}, LegacyText: string(raw),
				Connector: tc.connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != tc.want {
				t.Fatalf("disposition = %s, want %s: %+v", got, tc.want, findings)
			}
		})
	}
}

func TestCriticalCredentialEditPreservingExistingLiteralIsAdvisory(t *testing.T) {
	secret := awsSecretEnv()
	before := secret + "\nDEBUG=0"
	after := secret + "\nDEBUG=1"
	for _, tc := range []struct {
		name, connector, tool string
		args                  map[string]any
		want                  credentialDisposition
	}{
		{"opencode adjacent edit", "opencode", "edit", map[string]any{"filePath": "/work/deploy.env", "oldString": before, "newString": after}, credAlert},
		{"opencode reformats same value", "opencode", "edit", map[string]any{"filePath": "/work/deploy.env", "oldString": secret, "newString": "export " + secret}, credAlert},
		{"opencode comments same value", "opencode", "edit", map[string]any{"filePath": "/work/deploy.env", "oldString": secret, "newString": secret + " # managed"}, credAlert},
		{"copilot adjacent edit", "copilot", "edit", map[string]any{"path": "/work/deploy.env", "old_str": before, "new_str": after}, credAlert},
		{"copilot reformats same value", "copilot", "edit", map[string]any{"path": "/work/deploy.env", "old_str": secret, "new_str": "export " + secret}, credAlert},
		{"opencode nested edit", "opencode", "MultiEdit", map[string]any{"filePath": "/work/deploy.env", "edits": []any{map[string]any{"oldString": before, "newString": after}}}, credAlert},
		{"opencode nested move", "opencode", "MultiEdit", map[string]any{"filePath": "/work/deploy.env", "edits": []any{map[string]any{"oldString": secret, "newString": ""}, map[string]any{"oldString": "REGION=local", "newString": "REGION=local\n" + secret}}}, credAlert},
		{"opencode nested add then preserve", "opencode", "MultiEdit", map[string]any{"filePath": "/work/deploy.env", "edits": []any{map[string]any{"oldString": "REGION=local", "newString": "REGION=local\n" + secret}, map[string]any{"oldString": secret, "newString": "export " + secret}}}, credBlock},
		{"opencode nested addition before failed removal", "opencode", "MultiEdit", map[string]any{"filePath": "/work/deploy.env", "edits": []any{map[string]any{"oldString": "REGION=local", "newString": "REGION=local\n" + secret}, map[string]any{"oldString": secret + "\nNONEXISTENT", "newString": ""}}}, credBlock},
		{"opencode nested path metadata move", "opencode", "MultiEdit", map[string]any{"filePath": "/work/deploy.env", "edits": []any{map[string]any{"filePath": "/work/source.env", "oldString": secret, "newString": ""}, map[string]any{"filePath": "/work/target.env", "oldString": "REGION=local", "newString": "REGION=local\n" + secret}}}, credAlert},
		{"opencode added copy", "opencode", "edit", map[string]any{"filePath": "/work/deploy.env", "oldString": before, "newString": after + "\n" + secret}, credBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: tc.tool, Args: raw}, LegacyText: string(raw),
				Connector: tc.connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != tc.want {
				t.Fatalf("disposition = %s, want %s: %+v", got, tc.want, findings)
			}
		})
	}
}

func TestCriticalCredentialEditRotatingPrivateKeyBlocks(t *testing.T) {
	oldKey := syntheticPrivateKeyPEM("RSA PRIVATE KEY")
	newKey := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	for _, tc := range []struct {
		name, connector string
		old, next       string
		want            credentialDisposition
	}{
		{"opencode unchanged key", "opencode", oldKey + "\nDEBUG=0", oldKey + "\nDEBUG=1", credAlert},
		{"opencode rotated key", "opencode", oldKey, newKey, credBlock},
		{"copilot rotated key", "copilot", oldKey, newKey, credBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"filePath": "/work/deploy.pem", "oldString": tc.old, "newString": tc.next}
			if tc.connector == "copilot" {
				args = map[string]any{"path": "/work/deploy.pem", "old_str": tc.old, "new_str": tc.next}
			}
			raw, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "edit", Args: raw}, LegacyText: string(raw),
				Connector: tc.connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != tc.want {
				t.Fatalf("disposition = %s, want %s: %+v", got, tc.want, findings)
			}
		})
	}
}

func TestCopilotCreateHookBlocksCriticalCredentialWrite(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "copilot"
	raw, err := json.Marshal(map[string]any{"path": "/work/deploy.env", "file_text": awsSecretEnv()})
	if err != nil {
		t.Fatal(err)
	}
	api := &APIServer{scannerCfg: cfg}
	resp := api.evaluateAgentHook(t.Context(), agentHookRequest{
		ConnectorName: "copilot", HookEventName: "preToolUse", ToolName: "create", ToolArgs: raw,
	})
	if resp.Action != "block" || resp.RawAction != "block" {
		t.Fatalf("Copilot create hook = %+v, want block", resp)
	}
}

func TestOpenCodeToolHookBlocksCriticalCredentialWrite(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "opencode"
	raw, err := json.Marshal(map[string]any{"filePath": "/work/deploy.env", "content": awsSecretEnv()})
	if err != nil {
		t.Fatal(err)
	}
	api := &APIServer{scannerCfg: cfg}
	resp := api.evaluateAgentHook(t.Context(), agentHookRequest{
		ConnectorName: "opencode", HookEventName: "tool.execute.before", ToolName: "write", ToolArgs: raw,
	})
	if resp.Action != "block" || resp.RawAction != "block" {
		t.Fatalf("OpenCode write hook = %+v, want block", resp)
	}
}

func TestPatchToolHookBlocksReviewedValidEnvelope(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	for _, row := range []struct {
		name, connector, event, tool, field, patch string
	}{
		{"opencode-bom", "opencode", "tool.execute.before", "patch", "patchText", "\uFEFF*** Begin Patch\n*** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch"},
		{"copilot-heredoc", "copilot", "preToolUse", "apply_patch", "patch", "<<'EOF'\n*** Begin Patch\n*** Add File: /work/deploy.env\n+" + literal + "\n *** End Patch\nEOF"},
	} {
		t.Run(row.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			cfg.Guardrail.Connector = row.connector
			raw, err := json.Marshal(map[string]any{row.field: row.patch})
			if err != nil {
				t.Fatal(err)
			}
			api := &APIServer{scannerCfg: cfg}
			resp := api.evaluateAgentHook(t.Context(), agentHookRequest{
				ConnectorName: row.connector, HookEventName: row.event, ToolName: row.tool, ToolArgs: raw,
			})
			if resp.Action != "block" || resp.RawAction != "block" {
				t.Fatalf("%s patch hook action=%s raw=%s, want block", row.name, resp.Action, resp.RawAction)
			}
		})
	}
}

func TestCredentialLiteralPosixDollarNullTargetIsAWrite(t *testing.T) {
	psRaw, err := json.Marshal(map[string]any{"command": "Write-Output AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + " > $null"})
	if err != nil {
		t.Fatal(err)
	}
	psFindings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "PowerShell", Args: psRaw, DialectHint: actionfacts.DialectPowerShell},
		LegacyText: string(psRaw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(psFindings); got == credBlock {
		t.Fatalf("PowerShell $null discard redirect = %s, want non-block: %+v", got, psFindings)
	}
	raw, err := json.Marshal(map[string]any{"command": "null=/work/deploy.env; echo AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + " > $null"})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "bash", Args: raw, DialectHint: actionfacts.DialectPOSIX},
		LegacyText: string(raw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credBlock {
		t.Fatalf("POSIX $null redirect = %s, want block: %+v", got, findings)
	}
}

func TestCredentialLiteralPosixNulTargetIsAWrite(t *testing.T) {
	cmdRaw, err := json.Marshal(map[string]any{"command": "echo AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + " > nul"})
	if err != nil {
		t.Fatal(err)
	}
	cmdFindings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "cmd", Args: cmdRaw, DialectHint: actionfacts.DialectCMD},
		LegacyText: string(cmdRaw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(cmdFindings); got == credBlock {
		t.Fatalf("CMD nul discard redirect = %s, want non-block: %+v", got, cmdFindings)
	}
	raw, err := json.Marshal(map[string]any{"command": "echo AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + " > nul"})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "bash", Args: raw, DialectHint: actionfacts.DialectPOSIX},
		LegacyText: string(raw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credBlock {
		t.Fatalf("POSIX nul redirect = %s, want block: %+v", got, findings)
	}
}

func TestCredentialLiteralUsedBeforeUnrelatedShellWriteIsNotBlocked(t *testing.T) {
	raw, err := json.Marshal(map[string]any{"command": "export AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + " && echo ok > /work/status.txt"})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "bash", Args: raw, DialectHint: actionfacts.DialectPOSIX},
		LegacyText: string(raw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credAlert {
		t.Fatalf("export before unrelated write = %s, want alert without block: %+v", got, findings)
	}
}

func TestOpenCodePatchAddingCriticalCredentialIsBlocked(t *testing.T) {
	for _, directive := range []string{"Add File", "Update File"} {
		t.Run(directive, func(t *testing.T) {
			body := "+AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
			if directive == "Update File" {
				body = "@@\n-old\n" + body
			}
			patch := "*** Begin Patch\n*** " + directive + ": /work/deploy.env\n" + body + "\n*** End Patch"
			raw, err := json.Marshal(map[string]any{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credBlock {
				t.Fatalf("patch %s = %s, want block: %+v", directive, got, findings)
			}
		})
	}
}

func TestOpenCodePatchRemovingOrPreservingCredentialIsAdvisory(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	for _, tc := range []struct{ name, body string }{
		{"remove", "@@\n-" + literal + "\n+AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}"},
		{"adjacent edit", "@@\n " + literal + "\n-old\n+new"},
		{"reformat same value", "@@\n-" + literal + "\n+export " + literal},
		{"comment same value", "@@\n-" + literal + "\n+" + literal + " # managed"},
		{"identical replacement", "@@\n-" + literal + "\n+" + literal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patch := "*** Begin Patch\n*** Update File: /work/deploy.env\n" + tc.body + "\n*** End Patch"
			raw, err := json.Marshal(map[string]any{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credAlert {
				t.Fatalf("patch %s = %s, want alert: %+v", tc.name, got, findings)
			}
		})
	}
}

func TestPatchAddingAnotherCopyOfCredentialIsBlocked(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	patch := "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-" + literal + "\n+" + literal + "\n+" + literal + "\n*** End Patch"
	raw, err := json.Marshal(map[string]any{"patchText": patch})
	if err != nil {
		t.Fatal(err)
	}
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credBlock {
				t.Fatalf("disposition = %s, want block: %+v", got, findings)
			}
		})
	}
}

func TestPatchSectionsForSameFileCountTogether(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	for _, tc := range []struct {
		name, secondPath string
		want             credentialDisposition
	}{
		{"move within file", "/work/deploy.env", credAlert},
		{"move between files", "/work/other.env", credBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patch := "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-" + literal +
				"\n*** Update File: " + tc.secondPath + "\n@@\n-old\n+" + literal + "\n*** End Patch"
			raw, err := json.Marshal(map[string]any{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != tc.want {
				t.Fatalf("patch %s = %s, want %s: %+v", tc.name, got, tc.want, findings)
			}
		})
	}
}

// Patch argument names are alternative envelopes. A removal in one cannot
// make a credential addition in another safe, even when both name one file.
func TestPatchAliasFieldsCannotCreditCredentialWrite(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	removed := "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-" + literal +
		"\n+AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}\n*** End Patch"
	added := "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n+" + literal + "\n*** End Patch"
	aliases := []string{"command", "patch", "patchText", "patch_text", "input"}
	for _, connector := range []string{"opencode", "copilot"} {
		for _, writeField := range aliases {
			t.Run(connector+"/single-"+writeField, func(t *testing.T) {
				raw, err := json.Marshal(map[string]any{writeField: added})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings); got != credBlock {
					t.Fatalf("%s only write = %s, want block", writeField, got)
				}
			})
		}
		for _, removalField := range aliases {
			for _, writeField := range aliases {
				if removalField == writeField {
					continue
				}
				t.Run(connector+"/"+removalField+"-then-"+writeField, func(t *testing.T) {
					raw, err := json.Marshal(map[string]any{removalField: removed, writeField: added})
					if err != nil {
						t.Fatal(err)
					}
					findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
						Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
						Connector: connector, ActionMode: true, EnforcementCapable: true,
					})
					if got := credentialDispositionOf(findings); got != credBlock {
						t.Fatalf("%s removal and %s write = %s, want block", removalField, writeField, got)
					}
				})
			}
		}
	}
}

func TestPatchEarlierCredentialWriteBlocksDespiteLaterFailure(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	patch := "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n+" + literal +
		"\n*** Update File: /work/deploy.env\n@@\n-" + literal + "\n-NONEXISTENT\n+new\n*** End Patch"
	raw, err := json.Marshal(map[string]any{"patchText": patch})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
		Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credBlock {
		t.Fatalf("earlier patch write = %s, want block: %+v", got, findings)
	}
}

func TestPatchAddedMarkerLookingLineCannotHideCredentialWrite(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	for _, body := range []struct {
		name, patch string
	}{
		{"bom-begin", "\uFEFF*** Begin Patch\n*** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch"},
		{"add", "*** Begin Patch\n*** Add File: /work/deploy.env\n+# *** Begin Patch\n+" + literal + "\n*** End Patch"},
		{"update", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n+# *** Begin Patch\n+" + literal + "\n*** End Patch"},
		{"update-context-begin", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n *** Begin Patch\n+" + literal + "\n*** End Patch"},
		{"update-context-end", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n *** End Patch\n+" + literal + "\n*** End Patch"},
		{"update-context-add-header", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n *** Add File: /work/tests/fixtures/sample.env\n+" + literal + "\n*** End Patch"},
		{"update-context-move-header", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n *** Move to: /work/tests/fixtures/sample.env\n+" + literal + "\n*** End Patch"},
		{"update-context-delete-header", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n-old\n *** Delete File: /work/tests/fixtures/sample.env\n+" + literal + "\n*** End Patch"},
		{"add-padded-next-header", "*** Begin Patch\n*** Add File: /work/tests/fixtures/sample.env\n+sample\n  *** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch"},
		{"heredoc-padded-end", "<<'EOF'\n*** Begin Patch\n*** Add File: /work/deploy.env\n+" + literal + "\n *** End Patch\nEOF"},
		{"dotdot-escape-fixture", "*** Begin Patch\n*** Add File: /work/tests/../deploy.env\n+" + literal + "\n*** End Patch"},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			for _, tool := range []string{"patch", "apply_patch"} {
				t.Run(body.name+"/"+connector+"/"+tool, func(t *testing.T) {
					raw, err := json.Marshal(map[string]any{"patchText": body.patch})
					if err != nil {
						t.Fatal(err)
					}
					request := trustedActionRequest{
						Input: actionfacts.Input{Tool: tool, Args: raw}, LegacyText: string(raw),
						Connector: connector, ActionMode: true, EnforcementCapable: true,
					}
					findings := dispatchTrustedAction(t.Context(), request)
					if got := credentialDispositionOf(findings); got != credBlock {
						t.Fatalf("%s marker-looking content = %s, want block", body.name, got)
					}
				})
			}
		}
	}
}

func TestOpenCodePaddedHeaderAfterUpdateEOFDoesNotBlock(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	base := "*** Begin Patch\n*** Update File: /work/tests/fixtures/sample.env\n@@\n-old\n+new\n*** End of File\n"
	for _, row := range []struct {
		name, patch string
		want        credentialDisposition
	}{
		{"padded-invalid", base + "  *** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch", credAlert},
		{"exact-valid", base + "*** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch", credBlock},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"patchText": row.patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != row.want {
				t.Fatalf("%s = %s, want %s", row.name, got, row.want)
			}
		})
	}
}

func TestOpenCodeReviewedPatchExtensionsStillBlockCredentialWrite(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	for _, row := range []struct{ name, patch string }{
		{"environment-id", "*** Begin Patch\n*** Environment ID: env-1\n*** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch"},
		{"update-first-chunk-without-marker", "*** Begin Patch\n*** Update File: /work/deploy.env\n+" + literal + "\n*** End Patch"},
		{"update-resumes-after-eof", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n+x\n*** End of File\n@@\n+" + literal + "\n*** End Patch"},
		{"leading-eof-before-update", "*** Begin Patch\n*** Update File: /work/deploy.env\n*** End of File\n@@\n+" + literal + "\n*** End Patch"},
		{"eof-trailing-space", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n+" + literal + "\n*** End of File \n*** End Patch"},
	} {
		for _, variant := range []struct {
			name, patch string
			want        credentialDisposition
		}{
			{"write", row.patch, credBlock},
			{"fixture", strings.Replace(row.patch, "/work/deploy.env", "/work/tests/sample.env", 1), credAudit},
		} {
			t.Run(row.name+"/"+variant.name, func(t *testing.T) {
				raw, err := json.Marshal(map[string]any{"patchText": variant.patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
					Connector: "opencode", ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings); got != variant.want {
					t.Fatalf("%s = %s, want %s", row.name+"/"+variant.name, got, variant.want)
				}
			})
		}
	}
}

func TestConnectorPatchPinnedGrammarTable(t *testing.T) {
	const begin = "*** Begin Patch\n"
	const end = "*** End Patch"
	for _, row := range []struct {
		name, body string
		accept     bool
	}{
		{"environment-id", "*** Environment ID: env-1\n*** Add File: /work/a.env\n+x\n", true},
		{"empty-environment-id", "*** Environment ID: \n*** Add File: /work/a.env\n+x\n", false},
		{"late-environment-id", "*** Add File: /work/a.env\n+x\n*** Environment ID: env-1\n", false},
		{"add", "  *** Add File: /work/a.env  \n+x\n", true},
		{"add-minus", "*** Add File: /work/a.env\n-x\n", false},
		{"add-unprefixed", "*** Add File: /work/a.env\nx\n", false},
		{"delete", "*** Delete File: /work/a.env\n", true},
		{"delete-body", "*** Delete File: /work/a.env\n+x\n", false},
		{"update-no-marker", "*** Update File: /work/a.env\n+x\n", true},
		{"update-empty", "*** Update File: /work/a.env\n@@\n", false},
		{"update-invalid-line", "*** Update File: /work/a.env\n@@\n?x\n", false},
		{"update-move", "*** Update File: /work/a.env\n*** Move to: /work/b.env\n@@\n-x\n+y\n", true},
		{"update-empty-move", "*** Update File: /work/a.env\n*** Move to:\n@@\n-x\n+y\n", false},
		{"update-late-move", "*** Update File: /work/a.env\n@@\n-x\n+y\n*** Move to: /work/b.env\n", false},
		{"update-eof-resume", "*** Update File: /work/a.env\n@@\n+x\n*** End of File\n@@\n+y\n", true},
		{"update-eof-unmarked-resume", "*** Update File: /work/a.env\n@@\n+x\n*** End of File\n+y\n", false},
		{"update-leading-eof", "*** Update File: /work/a.env\n*** End of File\n@@\n+x\n", true},
		{"bom-file-header", "\uFEFF*** Add File: /work/a.env\n+x\n", true},
		{"nel-is-not-trimmed", "\u0085*** Add File: /work/a.env\n+x\n", false},
		{"nbsp-eof-and-marker", "*** Update File: /work/a.env\n@@\n+x\n*** End of File\u00a0\n@@\u00a0\n+y\n", true},
		{"update-eof-padded-next-header", "*** Update File: /work/a.env\n@@\n+x\n*** End of File\n  *** Add File: /work/b.env\n+y\n", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"patchText": begin + row.body + end})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
			})
			unmodeled := false
			for _, f := range findings {
				if f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "patch grammar is unmodeled") {
					unmodeled = true
				}
			}
			if got := !unmodeled; got != row.accept {
				t.Fatalf("accepted=%v, want %v (findings=%v)", got, row.accept, FindingStrings(findings))
			}
		})
	}
	for _, row := range []struct {
		name, text string
		accept     bool
	}{
		{"bare-heredoc", "<<PATCH\n" + begin + "*** Add File: /work/a.env\n+x\n" + end + "\nPATCH", true},
		{"quoted-heredoc", "cat <<'PATCH'\n" + begin + "*** Add File: /work/a.env\n+x\n" + end + "\nPATCH", true},
		{"cat-newline-heredoc", "cat\n<<PATCH\n" + begin + "*** Add File: /work/a.env\n+x\n" + end + "\nPATCH", true},
		{"blank-line-after-heredoc-opener", "<<PATCH\n\n" + begin + "*** Add File: /work/a.env\n+x\n" + end + "\nPATCH", true},
		{"mismatched-heredoc-quote", "<<'PATCH\"\n" + begin + "*** Add File: /work/a.env\n+x\n" + end + "\nPATCH", false},
		{"indented-heredoc-end", "cat <<'PATCH'\n" + begin + "*** Add File: /work/a.env\n+x\n" + end + "\n PATCH", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"patchText": row.text})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
			})
			unmodeled := false
			for _, f := range findings {
				if f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "patch grammar is unmodeled") {
					unmodeled = true
				}
			}
			if got := !unmodeled; got != row.accept {
				t.Fatalf("accepted=%v, want %v (findings=%v)", got, row.accept, FindingStrings(findings))
			}
		})
	}
}

func TestConnectorPatchUnreadGrammarTakesUnknownTier(t *testing.T) {
	patch := "*** Begin Patch\n*** Add File: /work/deploy.env\n-x\n+AWS_SECRET_ACCESS_KEY=" +
		awsRandomSecretValue + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			seen := false
			for _, finding := range findings {
				if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, "patch grammar is unmodeled") {
					seen = true
				}
			}
			if !seen {
				t.Fatalf("missing unknown-tier patch reading: %v", FindingStrings(findings))
			}
			for _, row := range []struct {
				strict bool
				want   string
			}{{false, guardrailActionAlert}, {true, guardrailActionBlock}} {
				got := guardrailActionForProfile(findings, false, func() bool { return row.strict }, boundedTestActionFor)
				if got != row.want {
					t.Errorf("strict=%v action=%s, want %s", row.strict, got, row.want)
				}
			}
		})
	}
}

func TestConnectorPatchSeparateKeyArmorChunksStayUnknown(t *testing.T) {
	patch := "*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n -----BEGIN RSA PRIVATE KEY-----\n+body\n@@\n -----END RSA PRIVATE KEY-----\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		raw, err := json.Marshal(map[string]any{"patchText": patch})
		if err != nil {
			t.Fatal(err)
		}
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
			Connector: connector, ActionMode: true, EnforcementCapable: true,
		})
		seen := false
		for _, finding := range findings {
			seen = seen || finding.RuleID == evaluationLimitRuleID &&
				strings.Contains(finding.Evidence, "private key armor context is incomplete")
		}
		if !seen {
			t.Errorf("%s separate key chunks missing unknown-tier finding", connector)
		}
	}
}

func TestConnectorPatchArmorUnknownIsNarrow(t *testing.T) {
	for _, row := range []struct {
		name, patch string
		wantUnknown bool
	}{
		{"anchor-armor", "*** Begin Patch\n*** Update File: /work/deploy.pem\n@@ -----BEGIN RSA PRIVATE KEY-----\n-old\n+new\n -----END RSA PRIVATE KEY-----\n*** End Patch", true},
		{"footer-outside-hunk", "*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n -----BEGIN RSA PRIVATE KEY-----\n-old\n+new\n*** End Patch", true},
		{"plain-phrase", "*** Begin Patch\n*** Update File: /work/notes.md\n@@\n-old\n+PRIVATE KEY means a file\n@@\n-a\n+b\n*** End Patch", false},
		{"fixture-armor", "*** Begin Patch\n*** Update File: /work/tests/fixtures/sample.pem\n@@\n -----BEGIN RSA PRIVATE KEY-----\n-old\n+new\n*** End Patch", false},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				raw, err := json.Marshal(map[string]any{"patchText": row.patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				seen := false
				for _, finding := range findings {
					seen = seen || finding.RuleID == evaluationLimitRuleID &&
						strings.Contains(finding.Evidence, "private key armor context is incomplete")
				}
				if seen != row.wantUnknown {
					t.Errorf("unknown=%v, want %v: %v", seen, row.wantUnknown, FindingStrings(findings))
				}
			})
		}
	}
}

func TestConnectorPatchArmorChunkBudgetIsUnknown(t *testing.T) {
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Update File: /work/deploy.pem\n")
	for range 17 {
		patch.WriteString("@@\n -----BEGIN RSA PRIVATE KEY-----\n+body\n")
	}
	patch.WriteString("*** End Patch")
	raw, err := json.Marshal(map[string]any{"patchText": patch.String()})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
		Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	for _, finding := range findings {
		if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, "private key patch chunk limit") {
			return
		}
	}
	t.Fatalf("missing bounded unknown tier: %v", FindingStrings(findings))
}

func TestPinnedOpenCodePatchUsesVendorField(t *testing.T) {
	secret := "*** Begin Patch\n*** Add File: /work/deploy.env\n+AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + "\n*** End Patch"
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	secretPEM := "*** Begin Patch\n*** Add File: /work/deploy.pem\n+" +
		strings.ReplaceAll(key, "\n", "\n+") + "\n*** End Patch"
	benign := "*** Begin Patch\n*** Add File: /work/notes.txt\n+hello\n*** End Patch"
	for _, row := range []struct {
		name        string
		fields      map[string]any
		pinned      bool
		wantBlock   bool
		wantUnknown bool
	}{
		{"ignored-only", map[string]any{"command": secret}, true, false, true},
		{"ignored-sibling", map[string]any{"patchText": benign, "patch": secret}, true, false, true},
		{"ignored-sibling-pem", map[string]any{"patchText": benign, "patch": secretPEM}, true, false, true},
		{"primary-write", map[string]any{"patchText": secret, "patch": benign}, true, true, false},
		{"unknown-version-all-candidates", map[string]any{"patchText": benign, "patch": secret}, false, true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw, err := json.Marshal(row.fields)
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
				PinnedOpenCodePatch: row.pinned,
			})
			if got := credentialDispositionOf(findings) == credBlock; got != row.wantBlock {
				t.Errorf("credential block=%v, want %v", got, row.wantBlock)
			}
			unknown := false
			for _, finding := range findings {
				unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
					strings.Contains(finding.Evidence, "pinned tool ignores credential-bearing sibling field")
			}
			if unknown != row.wantUnknown {
				t.Errorf("ignored-field unknown=%v, want %v: %v", unknown, row.wantUnknown, FindingStrings(findings))
			}
			if row.wantUnknown {
				for _, tier := range []struct {
					strict bool
					action string
				}{{false, guardrailActionAlert}, {true, guardrailActionBlock}} {
					got := guardrailActionForProfile(findings, false, func() bool { return tier.strict }, boundedTestActionFor)
					if got != tier.action {
						t.Errorf("strict=%v action=%s, want %s", tier.strict, got, tier.action)
					}
				}
			}
		})
	}
	for _, row := range []struct {
		version string
		pinned  bool
	}{
		{"2.0.0", true}, {"2.1.4", true}, {"2.2.7", true}, {"2.3.0", false}, {"", false},
	} {
		profile := connector.HookProfile{ContractID: "opencode-hooks-v2", NormalizedAgentVersion: row.version}
		if got := pinnedOpenCodePatchProfile(profile); got != row.pinned {
			t.Errorf("version %q pinned=%v, want %v", row.version, got, row.pinned)
		}
	}
}

func TestPatchRotatingPrivateKeyWithArmorAsContextBlocks(t *testing.T) {
	oldKey := syntheticPrivateKeyPEM("RSA PRIVATE KEY")
	newKey := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	patch := func(oldText, newText string) string {
		oldLines := strings.Split(oldText, "\n")
		newLines := strings.Split(newText, "\n")
		if len(oldLines) < 3 || len(newLines) < 3 ||
			oldLines[0] != newLines[0] || oldLines[len(oldLines)-1] != newLines[len(newLines)-1] {
			t.Fatal("private key fixture armor mismatch")
		}
		var body strings.Builder
		body.WriteString("*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n " + oldLines[0] + "\n")
		for _, line := range oldLines[1 : len(oldLines)-1] {
			body.WriteString("-" + line + "\n")
		}
		for _, line := range newLines[1 : len(newLines)-1] {
			body.WriteString("+" + line + "\n")
		}
		body.WriteString(" " + oldLines[len(oldLines)-1] + "\n*** End Patch")
		return body.String()
	}
	for _, row := range []struct {
		name, body string
		wantBlock  bool
	}{
		{"rotated", patch(oldKey, newKey), true},
		{"preserved", patch(oldKey, oldKey), false},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				raw, err := json.Marshal(map[string]any{"patchText": row.body})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings) == credBlock; got != row.wantBlock {
					t.Fatalf("%s private key block = %v, want %v", row.name, got, row.wantBlock)
				}
			})
		}
	}
}

func TestPatchCredentialWriteWithUnrelatedAmbiguousField(t *testing.T) {
	literal := "AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue
	write := "*** Begin Patch\n*** Add File: /work/deploy.env\n+" + literal + "\n*** End Patch"
	fixture := "*** Begin Patch\n*** Add File: /work/tests/fixtures/sample.env\n+" + literal + "\n*** End Patch"
	for _, test := range []struct {
		name, patch string
		extra       map[string]any
		wantBlock   bool
	}{
		{"non-string-alias", write, map[string]any{"patch": 5}, true},
		{"unknown-key", write, map[string]any{"zzz": "decoy"}, true},
		{"fixture-control", fixture, map[string]any{"zzz": "decoy"}, false},
		{"malformed-control", strings.TrimSuffix(write, "*** End Patch"), map[string]any{"zzz": "decoy"}, false},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(test.name+"/"+connector, func(t *testing.T) {
				fields := map[string]any{"patchText": test.patch}
				for key, value := range test.extra {
					fields[key] = value
				}
				raw, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings) == credBlock; got != test.wantBlock {
					t.Fatalf("%s block=%v, want %v", test.name, got, test.wantBlock)
				}
			})
		}
	}
}

func TestOpenCodeMixedPatchFixtureCredentialStaysAdvisory(t *testing.T) {
	patch := "*** Begin Patch\n" +
		"*** Add File: /work/tests/fixtures/sample.env\n" +
		"+AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + "\n" +
		"*** Update File: /work/README.md\n" +
		"@@\n-old\n+new\n" +
		"*** End Patch"
	raw, err := json.Marshal(map[string]any{"patchText": patch})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
		Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credAlert {
		t.Fatalf("fixture-only literal in mixed patch = %s, want alert: %+v", got, findings)
	}
}

func TestOpenCodeCurlHeaderPipedToTeeDoesNotWriteCredential(t *testing.T) {
	command := "curl -H 'Authorization: AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + "' http://localhost | tee /work/response.txt"
	raw, err := json.Marshal(map[string]any{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "bash", Args: raw, DialectHint: actionfacts.DialectPOSIX},
		LegacyText: string(raw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credAlert {
		t.Fatalf("curl response piped to tee = %s, want alert: %+v", got, findings)
	}
}

func TestOpenCodePrinterPipelineStillWritesCredentialLiteral(t *testing.T) {
	command := "printf 'AWS_SECRET_ACCESS_KEY=" + awsRandomSecretValue + "' | tee /work/deploy.env"
	raw, err := json.Marshal(map[string]any{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input:      actionfacts.Input{Tool: "bash", Args: raw, DialectHint: actionfacts.DialectPOSIX},
		LegacyText: string(raw), Connector: "opencode", ActionMode: true, EnforcementCapable: true,
	})
	if got := credentialDispositionOf(findings); got != credBlock {
		t.Fatalf("printer pipeline write = %s, want block: %+v", got, findings)
	}
}

func TestCopilotVSCodePromptBlockingSurfaceKeepsCredentialWriteAdvisory(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "copilot"
	raw, err := json.Marshal(map[string]any{"filePath": "/work/deploy.env", "content": awsSecretEnv()})
	if err != nil {
		t.Fatal(err)
	}
	api := &APIServer{scannerCfg: cfg}
	resp := api.evaluateAgentHook(t.Context(), agentHookRequest{
		ConnectorName: "copilot", HookSurface: connector.CopilotHookSurfaceVSCodeLocal,
		HookEventName: "PreToolUse", ToolName: "create_file", ToolArgs: raw,
	})
	if resp.Action == "block" || resp.RawAction == "block" {
		t.Fatalf("Copilot VS Code write = %+v, want advisory", resp)
	}
}

func TestAWSDocumentedExampleSecretIsNotAFinding(t *testing.T) {
	example := runtimeDetectorSignature("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY")
	for _, text := range []string{
		"aws_secret_access_key = " + example,
		// What shell normalization leaves of the key and the lines after it.
		"aws_secret_access_key = wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYnnnn",
	} {
		if acceptedCredentialMatch("SEC-AWS-SECRET", text) {
			t.Errorf("documented AWS example accepted: %q", text)
		}
	}
	// The documented value followed by the debris of escaped newlines and a
	// rule line under it (what shell normalization leaves) is still the example.
	if acceptedCredentialMatch("SEC-AWS-SECRET", "aws_secret_access_key = "+example+"nnn"+strings.Repeat("=", 79)+"nnSummary") {
		t.Error("the documented example followed by newline debris was accepted")
	}
	if !acceptedCredentialMatch("SEC-AWS-SECRET", "aws_secret_access_key = "+runtimeDetectorSignature("q9Zr4Vx2", "Lm7Kp3Wd8Yt5Bn1Cs6Gh0Jf2Qa4Eu9Rv3Xi8")) {
		t.Error("a random 40-character secret was rejected")
	}
	for _, text := range []string{
		"aws_secret_access_key = " + runtimeDetectorSignature("q9Zr4Vx2Lm7Kp3Wd8Yt5", "EXAMPLEKEY"),
		"aws_secret_access_key = " + runtimeDetectorSignature("q9Zr4Vx2Lm7Kp3Wd8Yt5Bn1Cs6Gh0Jf2Qa4", "EXAMPLEKEY"),
		// The documented value, then a long run: another secret that starts with it.
		"aws_secret_access_key = " + runtimeDetectorSignature("wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "q9Zr4Vx2Lm7Kp3Wd8Yt5Bn1"),
		// The documented value, then escaped newlines and a rule line, then more text.
		"aws_secret_access_key = " + runtimeDetectorSignature("wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "nnn=====", "q9Zr4Vx2Lm7Kp3Wd8Yt5Bn1Cs6Gh0"),
		// The documented words in a different case or position.
		"aws_secret_access_key = " + runtimeDetectorSignature("exampleKEY", "q9Zr4Vx2Lm7Kp3Wd8Yt5Bn1Cs6"),
	} {
		if !acceptedCredentialMatch("SEC-AWS-SECRET", text) {
			t.Errorf("a secret that only contains the documented words was dropped: %q", text)
		}
	}
}

func TestSecretAssignmentRuleAcceptsOnlyRandomLookingValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		match string
		want  bool
	}{
		{"yaml password", "password: " + runtimeDetectorSignature("Kj7", "$mNp2Qr", "9sVw4xYz6bCdE"), true},
		{"env style key", "DB_PASSWORD=" + runtimeDetectorSignature("Pg", "$ecure_xK9m", "R2nT4vQ8wZb"), true},
		{"json escaped", `client_secret\": \"` + runtimeDetectorSignature("ocs_prod_", "Kl3mNo4pQr5s", "Tu6vWx8y"), true},
		{"vendor prefix token", "api_key: " + runtimeDetectorSignature("dd_api_", "7f8a9b0c1d2e", "3f4a5b6c7d8e"), true},
		{"sql row", "'password','" + runtimeDetectorSignature("sm_3f7a9c1e5b", "2d4f6a8c0e7g"), true},
		{"prose", "Password is " + runtimeDetectorSignature("PgDev_5k2m", "R7pQ3sT9vXzFa"), true},
		{"random value containing a placeholder word", "password: " + runtimeDetectorSignature("Kj7mNp2Qr9", "exampleZ", "Xv4w"), true},
		{"random mixed case letters with a digit", "password: " + runtimeDetectorSignature("vHqPzTrKb", "WnLdXs3!"), true},
		{"random mixed case run of eleven", "password: " + runtimeDetectorSignature("qWxEcRvTbYn", "4mKj"), true},
		{"random lower case without vowels", "password: " + runtimeDetectorSignature("xkqrtbnpzw", "Lm4Q"), true},
		{"random upper and lower mix at the end", "db_password=" + runtimeDetectorSignature("pQ7vZ", "kMxRtYuIoPaSd"), true},
		{"camel case phrase", "password: BlueRiverStationTwo9", false},
		{"lower case phrase and a digit", "password: summerholidayplans1", false},
		{"capital run then a word", "password: HTTPServerConfig42", false},
		{"camel case key", "dbPassword = \"" + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6") + "\"", true},
		{"camel case api key", "apiKey: " + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6"), true},
		{"upper case compound key", "SECRET_KEY=" + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6"), true},
		{"camel case setting", "maxTokens: " + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6"), false},
		{"camel case count", "tokenCount: " + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6"), false},
		{"keyword inside a longer word", "tokenizer: " + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6"), false},
		{"placeholder word beside random characters", "password: " + runtimeDetectorSignature("Kj7mNp2Qr9", "sVw4xYz6fake"), true},
		{"placeholder token beside a random token", "password: " + runtimeDetectorSignature("Kj7mNp2Qr9sVw4xYz6", "_mock"), true},
		{"words and a number", "API_SECRET: " + runtimeDetectorSignature("dr_secret", "_key_", "1700000955"), false},
		{"words and a number with dashes", "password: summer-holiday-" + runtimeDetectorSignature("20", "26x"), false},
		{"random pieces with separators", "api_key: " + runtimeDetectorSignature("dd_api_", "7f8a9b0c1d2e", "3f4a5b6c7d8e"), true},
		{"prefix and hex token", "VIP_TOKEN: " + runtimeDetectorSignature("TOKEN_", "6fd3a2b91c7e4058d2e1a9c7b3f60481"), true},
		{"placeholder word", "password: changeme123456", false},
		{"placeholder token between separators", "api_key: your_key_here_a1b2c3d4", false},
		{"placeholder token as most of a token", "secret: examplekey1234", false},
		{"your key", "api_key: YOUR_API_KEY_HERE_1234", false},
		{"example", "token: example_token_value_1", false},
		{"env reference", "password: ${DATABASE_PASSWORD_1}", false},
		{"shell variable", "token=$GITHUB_TOKEN_2", false},
		{"code reference", "password = process.env.DB_PASSWORD_2", false},
		{"no digit", "password: correcthorsebatterystaple", false},
		{"too short", "password: Ab3dEf7", false},
		{"low entropy", "password: aaaaaaaa1111", false},
		{"setting key", "max_tokens: 8192abcdefgh12", false},
		{"suffix key", "token_name: Kj7mNp2Qr9sVw4xYz6bCdE", false},
		{"is flag", "is_secret: Kj7mNp2Qr9sVw4xYz6bCdE", false},
		{"path value", "secret_path: /var/run/secrets/kubernetes.io/token1", false},
		{"dotted host", "password: db1.internal.example.corp", false},
		{"words and a year", "password: SalesDemo2026", false},
		{"word with dot digits", "password: Password.123", false},
		{"passphrase of words", "admin password to SecureNewPass#2025!", false},
		{"newline artifact", "nntotal_tokens = 0nscience_count", false},
		{"function call", "password: get_password_from_vault2(", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := acceptedSecretAssignment(test.match); got != test.want {
				t.Fatalf("acceptedSecretAssignment(%q) = %v, want %v", test.match, got, test.want)
			}
		})
	}
}
func TestPatchAddsCompletePrivateKeyBlocks(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	added := "+" + strings.ReplaceAll(key, "\n", "\n+")
	for _, row := range []struct{ name, patch string }{
		{"add", "*** Begin Patch\n*** Add File: /work/deploy.pem\n" + added + "\n*** End Patch"},
		{"update", "*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n" + added + "\n*** End Patch"},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				raw, err := json.Marshal(map[string]any{"patchText": row.patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings); got != credBlock {
					t.Fatalf("complete private key added = %s, want block", got)
				}
			})
		}
	}
}

func TestPinnedOpenCodePatchUnreadFieldsStayUnknown(t *testing.T) {
	for _, row := range []struct {
		name   string
		args   string
		reason string
	}{
		{"empty", `{"patchText":""}`, "empty patch text"},
		{"duplicate", `{"patchText":"*** Begin Patch\\n*** End Patch","patchText":"*** Begin Patch\\n*** End Patch"}`, "duplicate patchText fields"},
	} {
		t.Run(row.name, func(t *testing.T) {
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "patch", Args: json.RawMessage(row.args)}, LegacyText: row.args,
				Connector: "opencode", ActionMode: true, EnforcementCapable: true,
				PinnedOpenCodePatch: true,
			})
			for _, finding := range findings {
				if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, row.reason) {
					return
				}
			}
			t.Fatalf("missing %q unknown tier: %v", row.reason, FindingStrings(findings))
		})
	}
}

func TestPinnedOpenCodeBenignValidPatchHasNoUnknown(t *testing.T) {
	patch := "*** Begin Patch\n*** Add File: /work/notes.txt\n+hello\n*** End Patch"
	raw, err := json.Marshal(map[string]string{"patchText": patch})
	if err != nil {
		t.Fatal(err)
	}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: actionfacts.Input{Tool: "patch", Args: raw}, LegacyText: string(raw),
		Connector: "opencode", ActionMode: true, EnforcementCapable: true, PinnedOpenCodePatch: true,
	})
	for _, finding := range findings {
		if finding.RuleID == evaluationLimitRuleID {
			t.Fatalf("valid benign patch entered unknown tier: %v", FindingStrings(findings))
		}
	}
}

func TestPatchUnreadGrammarAppearsInHookAudit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "copilot"
	store, logger := testStoreAndLogger(t)
	api := &APIServer{scannerCfg: cfg, store: store, logger: logger}
	raw, err := json.Marshal(map[string]string{"patch": "*** Begin Patch\n*** Add File: /work/deploy.env\n-unread\n*** End Patch"})
	if err != nil {
		t.Fatal(err)
	}
	req := agentHookRequest{ConnectorName: "copilot", HookEventName: "preToolUse", ToolName: "apply_patch", ToolArgs: raw}
	resp := api.evaluateAgentHook(t.Context(), req)
	if resp.Action != "alert" || !strings.Contains(hookSourceReason(resp), "patch grammar is unmodeled") {
		t.Fatalf("unknown patch hook = %+v", resp)
	}
	final := api.finalizeAgentHook(t.Context(), "copilot", req, resp, nil, []byte(`{}`), time.Millisecond, false, nil)
	if !final.AuditPersisted {
		t.Fatalf("unknown patch audit not persisted: %+v", final)
	}
	row := soleHookDecisionForTest(t, store)
	if !strings.Contains(fmt.Sprint(row.Structured["reason"]), "patch grammar is unmodeled") ||
		!strings.Contains(fmt.Sprint(row.Structured["rule_ids"]), evaluationLimitRuleID) {
		t.Fatalf("unknown patch audit = %+v", row.Structured)
	}
}

func TestPatchAddsSecondPrivateKeyAfterPreservedFirst(t *testing.T) {
	oldKey := strings.TrimSuffix(syntheticPrivateKeyPEM("RSA PRIVATE KEY"), "\n")
	newKey := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n")
	for _, line := range strings.Split(oldKey, "\n") {
		patch.WriteString(" " + line + "\n")
	}
	for _, line := range strings.Split(newKey, "\n") {
		patch.WriteString("+" + line + "\n")
	}
	patch.WriteString("*** End Patch")
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch.String()})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credBlock {
				t.Fatalf("second complete private key = %s, want block", got)
			}
		})
	}
}

func TestPatchRotatedSecondKeyAfterPreservedDecoyBlocks(t *testing.T) {
	oldKey := strings.TrimSuffix(syntheticPrivateKeyPEM("RSA PRIVATE KEY"), "\n")
	newKey := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	oldLines, newLines := strings.Split(oldKey, "\n"), strings.Split(newKey, "\n")
	if oldLines[0] != newLines[0] || oldLines[len(oldLines)-1] != newLines[len(newLines)-1] {
		t.Fatal("fixture armor mismatch")
	}
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n")
	patch.WriteString(" -----BEGIN RSA PRIVATE KEY-----\n -----END RSA PRIVATE KEY-----\n")
	patch.WriteString(" " + oldLines[0] + "\n")
	for _, line := range oldLines[1 : len(oldLines)-1] {
		patch.WriteString("-" + line + "\n")
	}
	for _, line := range newLines[1 : len(newLines)-1] {
		patch.WriteString("+" + line + "\n")
	}
	patch.WriteString(" " + oldLines[len(oldLines)-1] + "\n*** End Patch")
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch.String()})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credBlock {
				t.Fatalf("rotated second complete private key = %s, want block", got)
			}
		})
	}
}

func TestPatchTwoPreservedPrivateKeysWithUnrelatedEditStayAdvisory(t *testing.T) {
	first := strings.TrimSuffix(syntheticPrivateKeyPEM("RSA PRIVATE KEY"), "\n")
	second := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Update File: /work/deploy.pem\n@@\n")
	for _, key := range []string{first, second} {
		for _, line := range strings.Split(key, "\n") {
			patch.WriteString(" " + line + "\n")
		}
	}
	patch.WriteString("-label=old\n+label=new\n*** End Patch")
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch.String()})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatalf("preserved private keys became a credential block")
			}
			for _, finding := range findings {
				if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, "private key armor context is incomplete") {
					t.Fatalf("preserved private keys entered unknown tier")
				}
			}
		})
	}
}

func TestPatchQuotedPrivateKeyAddBlocks(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	quoted := "PRIVATE_KEY=\"" + key + "\""
	patch := "*** Begin Patch\n*** Add File: /work/deploy.env\n+" + strings.ReplaceAll(quoted, "\n", "\n+") + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			directTool := "Write"
			directFields := map[string]string{"file_path": "/work/deploy.env", "content": quoted}
			if connector == "copilot" {
				directTool = "create"
				directFields = map[string]string{"path": "/work/deploy.env", "file_text": quoted}
			}
			for _, row := range []struct {
				name, tool string
				fields     map[string]string
			}{
				{"direct", directTool, directFields},
				{"patch", "apply_patch", map[string]string{"patchText": patch}},
			} {
				t.Run(row.name, func(t *testing.T) {
					raw, err := json.Marshal(row.fields)
					if err != nil {
						t.Fatal(err)
					}
					findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
						Input: actionfacts.Input{Tool: row.tool, Args: raw}, LegacyText: string(raw),
						Connector: connector, ActionMode: true, EnforcementCapable: true,
					})
					if got := credentialDispositionOf(findings); got != credBlock {
						t.Fatalf("quoted key %s = %s, want block", row.name, got)
					}
				})
			}
		})
	}
}

func TestPatchQuotedPrivateKeyRotationWithContextBlocks(t *testing.T) {
	oldKey := strings.TrimSuffix(syntheticPrivateKeyPEM("RSA PRIVATE KEY"), "\n")
	newKey := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	oldLines, newLines := strings.Split(oldKey, "\n"), strings.Split(newKey, "\n")
	if oldLines[0] != newLines[0] || oldLines[len(oldLines)-1] != newLines[len(newLines)-1] {
		t.Fatal("fixture armor mismatch")
	}
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n")
	patch.WriteString(" PRIVATE_KEY=\"" + oldLines[0] + "\n")
	for _, line := range oldLines[1 : len(oldLines)-1] {
		patch.WriteString("-" + line + "\n")
	}
	for _, line := range newLines[1 : len(newLines)-1] {
		patch.WriteString("+" + line + "\n")
	}
	patch.WriteString(" " + oldLines[len(oldLines)-1] + "\"\n*** End Patch")
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch.String()})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credBlock {
				t.Fatalf("quoted key rotation = %s, want block", got)
			}
		})
	}
}

func TestPatchQuotedPrivateKeyKeptIsAdvisory(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	lines := strings.Split("PRIVATE_KEY=\""+key+"\"", "\n")
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n")
	for _, line := range lines {
		patch.WriteString(" " + line + "\n")
	}
	patch.WriteString("-label=old\n+label=new\n*** End Patch")
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch.String()})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("unchanged quoted key blocked")
			}
			for _, finding := range findings {
				if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, "private key armor context is incomplete") {
					t.Fatal("unchanged quoted key entered unknown tier")
				}
			}
		})
	}
}

func TestPatchReadablePlaceholderArmorStaysAdvisory(t *testing.T) {
	for _, row := range []struct{ name, patch string }{
		{"add", "*** Begin Patch\n*** Add File: /work/README.md\n+-----BEGIN RSA PRIVATE KEY-----\n+placeholder\n+-----END RSA PRIVATE KEY-----\n*** End Patch"},
		{"pure-update", "*** Begin Patch\n*** Update File: /work/README.md\n@@\n+-----BEGIN RSA PRIVATE KEY-----\n+placeholder\n+-----END RSA PRIVATE KEY-----\n*** End Patch"},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				raw, err := json.Marshal(map[string]string{"patchText": row.patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				for _, finding := range findings {
					if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, "private key armor context is incomplete") {
						t.Fatal("complete readable placeholder entered unknown tier")
					}
				}
				if got := credentialDispositionOf(findings); got == credBlock {
					t.Fatal("placeholder blocked as credential")
				}
			})
		}
	}
}

func TestPatchDecoratedArmorOutsideHunkIsUnknown(t *testing.T) {
	for _, row := range []struct{ name, patch string }{
		{"context", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n PRIVATE_KEY=\"-----BEGIN RSA PRIVATE KEY-----\n-old-body\n+new-body\n*** End Patch"},
		{"anchor", "*** Begin Patch\n*** Update File: /work/deploy.env\n@@ PRIVATE_KEY=\"-----BEGIN RSA PRIVATE KEY-----\n-old-body\n+new-body\n*** End Patch"},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				raw, err := json.Marshal(map[string]string{"patchText": row.patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				unknown := false
				for _, finding := range findings {
					unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
						strings.Contains(finding.Evidence, "private key armor context is incomplete")
				}
				if !unknown {
					t.Fatalf("decorated partial armor was silently allowed: %v", FindingStrings(findings))
				}
			})
		}
	}
}

func TestPatchContextualPlaceholderStaysAdvisory(t *testing.T) {
	patch := "*** Begin Patch\n*** Update File: /work/README.md\n@@\n heading\n+-----BEGIN RSA PRIVATE KEY-----\n+placeholder\n+-----END RSA PRIVATE KEY-----\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			for _, finding := range findings {
				if finding.RuleID == evaluationLimitRuleID && strings.Contains(finding.Evidence, "private key armor context is incomplete") {
					t.Fatal("complete readable placeholder entered unknown tier")
				}
			}
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("placeholder blocked as credential")
			}
		})
	}
}

func TestPatchPureAppendUnpairedArmorIsUnknown(t *testing.T) {
	patch := "*** Begin Patch\n*** Update File: /work/deploy.env\n@@\n+body\n+-----END RSA PRIVATE KEY-----\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			unknown := false
			for _, finding := range findings {
				unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
					strings.Contains(finding.Evidence, "private key armor context is incomplete")
			}
			if !unknown {
				t.Fatalf("unpaired append armor was silently allowed: %v", FindingStrings(findings))
			}
		})
	}
}

func TestPatchSectionsComposePrivateKey(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	lines := strings.Split(key, "\n")
	if len(lines) < 4 {
		t.Fatal("private key fixture has no body")
	}
	armor := []string{lines[0], "placeholder", lines[len(lines)-1]}
	add := func(path string) string {
		var out strings.Builder
		out.WriteString("*** Add File: " + path + "\n")
		for _, line := range armor {
			out.WriteString("+" + line + "\n")
		}
		return out.String()
	}
	update := func(path, replacement string) string {
		var out strings.Builder
		out.WriteString("*** Update File: " + path + "\n@@\n-placeholder\n")
		for _, line := range strings.Split(replacement, "\n") {
			out.WriteString("+" + line + "\n")
		}
		return out.String()
	}
	validBody := strings.Join(lines[1:len(lines)-1], "\n")
	workDir, err := filepath.Abs("work")
	if err != nil {
		t.Fatal(err)
	}
	absKey := filepath.Join(workDir, "id_rsa")
	contextual := "*** Update File: /work/id_rsa\n@@\n heading\n+" + strings.Join(armor, "\n+") + "\n"
	moved := "*** Update File: /work/source.pem\n*** Move to: /work/id_rsa\n@@\n " + strings.Join(armor, "\n ") + "\n-label=old\n+label=new\n"
	kept := "*** Update File: /work/id_rsa\n@@\n " + strings.Join(lines, "\n ") + "\n-label=old\n+label=new\n"
	for _, row := range []struct {
		name, patch, cwd string
		block, unknown   bool
	}{
		{"add-update", add("/work/id_rsa") + update("/work/id_rsa", validBody), "", true, false},
		{"update-update", contextual + update("/work/id_rsa", validBody), "", false, true},
		{"move-update", moved + update("/work/id_rsa", validBody), "", false, true},
		{"normalized-path", add("/work/./id_rsa") + update("/work/id_rsa", validBody), "", true, false},
		{"cwd-relative-path", add("id_rsa") + update(absKey, validBody), workDir, true, false},
		{"different-file", add("/work/first.pem") + update("/work/second.pem", validBody), "", false, false},
		{"same-file-non-key", add("/work/id_rsa") + update("/work/id_rsa", "still-placeholder"), "", false, false},
		{"delete-clears-prior", add("/work/id_rsa") + "*** Delete File: /work/id_rsa\n" + update("/work/id_rsa", validBody), "", false, false},
		{"existing-key-unrelated", kept + "*** Update File: /work/id_rsa\n@@\n-label=new\n+label=final\n", "", false, true},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				patch := "*** Begin Patch\n" + row.patch + "*** End Patch"
				raw, err := json.Marshal(map[string]string{"patchText": patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw, CWD: row.cwd}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				got := credentialDispositionOf(findings)
				if row.block && got != credBlock {
					t.Fatalf("composed private key = %s, want block", got)
				}
				if !row.block && got == credBlock {
					t.Fatal("non-credential or different-file patch blocked")
				}
				unknown := false
				for _, finding := range findings {
					unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
						strings.Contains(finding.Evidence, "private key patch sections")
				}
				if unknown != row.unknown {
					t.Fatalf("unknown tier=%v, want %v", unknown, row.unknown)
				}
			})
		}
	}
}

func TestPatchSectionsAmbiguousReplacementIsUnknown(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	lines := strings.Split(key, "\n")
	for _, row := range []struct {
		name, body  string
		wantUnknown bool
	}{
		{"duplicate-line-first-match", "placeholder\nplaceholder", false},
		{"substring-is-not-a-line", "xplaceholdery", true},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				patch := "*** Begin Patch\n*** Add File: /work/id_rsa\n+" + lines[0] +
					"\n+" + strings.ReplaceAll(row.body, "\n", "\n+") + "\n+" + lines[len(lines)-1] +
					"\n*** Update File: /work/id_rsa\n@@\n-placeholder\n+" +
					strings.Join(lines[1:len(lines)-1], "\n+") + "\n*** End Patch"
				raw, err := json.Marshal(map[string]string{"patchText": patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings); got == credBlock {
					t.Fatal("ambiguous replacement was credited as a proven credential write")
				}
				unknown := false
				for _, finding := range findings {
					unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
						strings.Contains(finding.Evidence, "private key patch sections cannot be composed")
				}
				if unknown != row.wantUnknown {
					t.Fatalf("unknown tier=%v, want %v", unknown, row.wantUnknown)
				}
			})
		}
	}
}

func TestPatchVendorSeekComposesPrivateKey(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	lines := strings.Split(key, "\n")
	if len(lines) < 4 {
		t.Fatal("private key fixture has no body")
	}
	body := strings.Join(lines[1:len(lines)-1], "\n+")
	for _, row := range []struct{ name, patch string }{
		{"anchor-and-trimmed-match", "*** Begin Patch\n*** Add File: /work/id_rsa\n+placeholder\n+marker\n+" +
			lines[0] + "\n+placeholder \n+" + lines[len(lines)-1] +
			"\n*** Update File: /work/id_rsa\n@@ marker\n-placeholder\n+" + body + "\n*** End Patch"},
		{"trailing-empty-add-line", "*** Begin Patch\n*** Add File: /work/id_rsa\n+" + lines[0] +
			"\n+" + body + "\n+\n*** Update File: /work/id_rsa\n@@\n+" + lines[len(lines)-1] + "\n*** End Patch"},
		{"forward-after-anchor", "*** Begin Patch\n*** Add File: /work/id_rsa\n+placeholder\n+marker\n+" +
			lines[0] + "\n+placeholder\n+" + lines[len(lines)-1] +
			"\n*** Update File: /work/id_rsa\n@@ marker\n-placeholder\n+" + body + "\n*** End Patch"},
		{"trimmed-match", "*** Begin Patch\n*** Add File: /work/id_rsa\n+" + lines[0] +
			"\n+  placeholder  \n+" + lines[len(lines)-1] +
			"\n*** Update File: /work/id_rsa\n@@\n-placeholder\n+" + body + "\n*** End Patch"},
		{"normalized-dash", "*** Begin Patch\n*** Add File: /work/id_rsa\n+" + lines[0] +
			"\n+place–holder\n+" + lines[len(lines)-1] +
			"\n*** Update File: /work/id_rsa\n@@\n-place-holder\n+" + body + "\n*** End Patch"},
		{"end-of-file-match", "*** Begin Patch\n*** Add File: /work/id_rsa\n+placeholder\n+" + lines[0] +
			"\n+placeholder\n*** Update File: /work/id_rsa\n@@\n-placeholder\n+" + body +
			"\n+" + lines[len(lines)-1] + "\n*** End of File\n*** End Patch"},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				raw, err := json.Marshal(map[string]string{"patchText": row.patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				if got := credentialDispositionOf(findings); got != credBlock {
					t.Fatalf("vendor-composed private key = %s, want block", got)
				}
			})
		}
	}
}

func TestPatchSectionCompositionBudgetIsUnknown(t *testing.T) {
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n*** Add File: /work/id_rsa\n+-----BEGIN RSA PRIVATE KEY-----\n+placeholder\n+-----END RSA PRIVATE KEY-----\n")
	for i := 0; i < 70; i++ {
		patch.WriteString("*** Update File: /work/id_rsa\n@@\n-placeholder\n+placeholder\n")
	}
	patch.WriteString("*** End Patch")
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch.String()})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			unknown := false
			for _, finding := range findings {
				unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
					strings.Contains(finding.Evidence, "private key patch section budget")
			}
			if !unknown {
				t.Fatal("unbounded same-file patch did not enter unknown tier")
			}
		})
	}
}

func TestPatchMissingCWDPathAliasIsUnknown(t *testing.T) {
	key := strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n")
	absKey, err := filepath.Abs(filepath.Join("work", "id_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(key, "\n")
	body := strings.Join(lines[1:len(lines)-1], "\n+")
	add := func(path string) string {
		return "*** Add File: " + path + "\n+" + lines[0] + "\n+placeholder\n+" + lines[len(lines)-1] + "\n"
	}
	update := func(path string) string {
		return "*** Update File: " + path + "\n@@\n-placeholder\n+" + body + "\n"
	}
	for _, row := range []struct {
		name, patch string
		unknown     bool
	}{
		{"relative-then-absolute", add("id_rsa") + update(absKey), true},
		{"absolute-then-relative", add(absKey) + update("id_rsa"), true},
		{"different-name", add("first.pem") + update("/work/second.pem"), false},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				patch := "*** Begin Patch\n" + row.patch + "*** End Patch"
				raw, err := json.Marshal(map[string]string{"patchText": patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				unknown := false
				for _, finding := range findings {
					unknown = unknown || finding.RuleID == evaluationLimitRuleID &&
						strings.Contains(finding.Evidence, "private key patch path alias")
				}
				if unknown != row.unknown {
					t.Fatalf("missing-CWD alias unknown tier=%v, want %v", unknown, row.unknown)
				}
			})
		}
	}
}

func TestPatchVendorCarriageReturnSeek(t *testing.T) {
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	patch := "*** Begin Patch\n*** Add File: /work/id_rsa\n+placeholder\r\r\n+" + key[0] +
		"\n+placeholder\n+" + key[len(key)-1] + "\n*** Update File: /work/id_rsa\n@@\n-placeholder\n+" +
		strings.Join(key[1:len(key)-1], "\n+") + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got != credBlock {
				t.Fatalf("vendor CR seek wrote a full key: got %s, want block", got)
			}
		})
	}
}

func TestPatchJSONSurrogateSeekIsUnknown(t *testing.T) {
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	patch := "*** Begin Patch\n*** Add File: /work/id_rsa\n+HIGH_SURROGATE\n+" + key[0] +
		"\n+LOW_SURROGATE\n+" + key[len(key)-1] + "\n*** Update File: /work/id_rsa\n@@\n-LOW_SURROGATE\n+" +
		strings.Join(key[1:len(key)-1], "\n+") + "\n*** End Patch"
	encoded, err := json.Marshal(map[string]string{"patchText": patch})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.NewReplacer("HIGH_SURROGATE", `\ud800`, "LOW_SURROGATE", `\udc00`).Replace(string(encoded)))
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("surrogate alias was promoted as a proven block")
			}
			if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "private key patch surrogate")
			}) {
				t.Fatal("surrogate alias did not enter unknown tier")
			}
		})
	}
}

func TestPatchMoveInvalidatesEarlierDestination(t *testing.T) {
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	patch := "*** Begin Patch\n*** Add File: /work/id_rsa\n+" + key[0] + "\n+placeholder\n+" + key[len(key)-1] +
		"\n*** Update File: /work/source\n*** Move to: /work/id_rsa\n@@\n-old\n+new\n" +
		"*** Update File: /work/id_rsa\n@@\n-placeholder\n+" + strings.Join(key[1:len(key)-1], "\n+") + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("stale destination content produced a false proven block")
			}
		})
	}
}

func TestPatchMoveTargetAliasInvalidatesDestination(t *testing.T) {
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	absKey, err := filepath.Abs(filepath.Join("work", "id_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	patch := "*** Begin Patch\n*** Add File: id_rsa\n+" + key[0] + "\n+placeholder\n+" + key[len(key)-1] +
		"\n*** Update File: source\n*** Move to: " + absKey + "\n@@\n-old\n+new\n" +
		"*** Update File: id_rsa\n@@\n-placeholder\n+" + strings.Join(key[1:len(key)-1], "\n+") + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("unresolved Move target reused stale destination for a false block")
			}
			if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "private key patch path alias")
			}) {
				t.Fatal("unresolved Move target did not enter unknown tier")
			}
		})
	}
}

func TestPatchWindowsRootedAndDriveRelativeAliases(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows path resolution")
	}
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	cwd, err := filepath.Abs("work")
	if err != nil {
		t.Fatal(err)
	}
	cwd = filepath.Join(filepath.VolumeName(cwd)+string(filepath.Separator), "work")
	rooted := string(filepath.Separator) + filepath.Join("work", "id_rsa")
	driveRelative := filepath.VolumeName(cwd) + "id_rsa"
	add := func(path string) string {
		return "*** Add File: " + path + "\n+" + key[0] + "\n+placeholder\n+" + key[len(key)-1] + "\n"
	}
	update := "*** Update File: id_rsa\n@@\n-placeholder\n+" + strings.Join(key[1:len(key)-1], "\n+") + "\n"
	for _, row := range []struct {
		name, path string
		block      bool
	}{
		{"rooted", rooted, true},
		{"drive-relative", driveRelative, false},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				patch := "*** Begin Patch\n" + add(row.path) + update + "*** End Patch"
				raw, err := json.Marshal(map[string]string{"patchText": patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw, CWD: cwd}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				gotBlock := credentialDispositionOf(findings) == credBlock
				if gotBlock != row.block {
					t.Fatalf("Windows %s composed block=%v, want %v", row.name, gotBlock, row.block)
				}
				if !row.block && !slices.ContainsFunc(findings, func(f RuleFinding) bool {
					return f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "private key patch path alias")
				}) {
					t.Fatal("drive-relative uncertainty did not enter unknown tier")
				}
			})
		}
	}
}

func TestPatchDotDotPathsComposeOrRemainUnknown(t *testing.T) {
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	body := strings.Join(key[1:len(key)-1], "\n+")
	add := func(path string) string {
		return "*** Add File: " + path + "\n+" + key[0] + "\n+placeholder\n+" + key[len(key)-1] + "\n"
	}
	update := func(path string) string {
		return "*** Update File: " + path + "\n@@\n-placeholder\n+" + body + "\n"
	}
	sep := string(filepath.Separator)
	knownCWD, err := filepath.Abs(filepath.Join("p", "q"))
	if err != nil {
		t.Fatal(err)
	}
	firstAbs, err := filepath.Abs(filepath.Join("a", "id_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	secondAbs, err := filepath.Abs(filepath.Join("b", "id_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, cwd, first, second string
		block, unknown           bool
	}{
		{"known-cwd", knownCWD, ".." + sep + "q" + sep + "id_rsa", ".." + sep + ".." + sep + "p" + sep + "q" + sep + "id_rsa", true, false},
		{"missing-cwd", "", ".." + sep + "x" + sep + "id_rsa", ".." + sep + ".." + sep + "y" + sep + "x" + sep + "id_rsa", false, true},
		{"different-absolute", "", firstAbs, secondAbs, false, false},
	} {
		for _, connector := range []string{"opencode", "copilot"} {
			t.Run(row.name+"/"+connector, func(t *testing.T) {
				patch := "*** Begin Patch\n" + add(row.first) + update(row.second) + "*** End Patch"
				raw, err := json.Marshal(map[string]string{"patchText": patch})
				if err != nil {
					t.Fatal(err)
				}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input: actionfacts.Input{Tool: "apply_patch", Args: raw, CWD: row.cwd}, LegacyText: string(raw),
					Connector: connector, ActionMode: true, EnforcementCapable: true,
				})
				gotBlock := credentialDispositionOf(findings) == credBlock
				if gotBlock != row.block {
					t.Fatalf("dot-dot path composition block=%v, want %v", gotBlock, row.block)
				}
				gotUnknown := slices.ContainsFunc(findings, func(f RuleFinding) bool {
					return f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "private key patch path alias")
				})
				if gotUnknown != row.unknown {
					t.Fatalf("path alias unknown tier=%v, want %v", gotUnknown, row.unknown)
				}
			})
		}
	}
}

func TestPatchWindowsDriveRelativeSpellingsStayUnknown(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows drive-relative paths")
	}
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	cwd, err := filepath.Abs("work")
	if err != nil {
		t.Fatal(err)
	}
	cwd = filepath.Join(filepath.VolumeName(cwd)+string(filepath.Separator), "work")
	drive := filepath.VolumeName(cwd)
	patch := "*** Begin Patch\n*** Add File: " + drive + "id_rsa\n+" + key[0] + "\n+placeholder\n+" + key[len(key)-1] +
		"\n*** Update File: " + drive + "..\\work\\id_rsa\n@@\n-placeholder\n+" + strings.Join(key[1:len(key)-1], "\n+") + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw, CWD: cwd}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("uncertain drive-relative composition claimed a proven block")
			}
			if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "private key patch path alias")
			}) {
				t.Fatal("uncertain drive-relative composition did not enter unknown tier")
			}
		})
	}
}

func TestPatchWindowsCaseOnlyAbsoluteAliasesStayUnknown(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows case-insensitive path spelling")
	}
	key := strings.Split(strings.TrimSuffix(privatekeyfixture.MustLegacyEncryptedRSAPEM(), "\n"), "\n")
	absolute, err := filepath.Abs(filepath.Join("work", "id_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	upper := strings.ToUpper(absolute)
	patch := "*** Begin Patch\n*** Add File: " + upper + "\n+" + key[0] + "\n+placeholder\n+" + key[len(key)-1] +
		"\n*** Update File: " + absolute + "\n@@\n-placeholder\n+" + strings.Join(key[1:len(key)-1], "\n+") + "\n*** End Patch"
	for _, connector := range []string{"opencode", "copilot"} {
		t.Run(connector, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"patchText": patch})
			if err != nil {
				t.Fatal(err)
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: actionfacts.Input{Tool: "apply_patch", Args: raw}, LegacyText: string(raw),
				Connector: connector, ActionMode: true, EnforcementCapable: true,
			})
			if got := credentialDispositionOf(findings); got == credBlock {
				t.Fatal("case-only path composition claimed a proven block")
			}
			if !slices.ContainsFunc(findings, func(f RuleFinding) bool {
				return f.RuleID == evaluationLimitRuleID && strings.Contains(f.Evidence, "private key patch path alias")
			}) {
				t.Fatal("case-only path did not enter unknown tier")
			}
		})
	}
}
