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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// GAP-0028: offline sandbox images built from a base image without jq rely on
// root-owned python3 on DEFENSECLAW_BAKED_HOOK_PATH. Verify _sandbox.sh enables
// _dc_python3_usable only when jq is absent, decodes structured hook outputs and
// receipt/error fields cleanly, and runs python3 with -I -S so a planted
// sitecustomize.py never executes.
func TestSandboxHookJQFallbackUsesIsolatedPython3(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"python3", "tr", "uname", "head", "cat", "rm", "mktemp", "chmod"} {
		target := python
		if name != "python3" {
			p, err := exec.LookPath(name)
			if err != nil {
				continue
			}
			target = p
		}
		if err := os.Symlink(target, filepath.Join(binDir, name)); err != nil {
			t.Fatal(err)
		}
	}

	hookDir := filepath.Join(tmp, "hooks")
	if err := os.MkdirAll(hookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hardening, err := renderSandboxHardeningAt(binDir, filepath.Join(tmp, "logs"))
	if err != nil {
		t.Fatalf("renderSandboxHardeningAt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, "_hardening.sh"), hardening, 0o644); err != nil {
		t.Fatal(err)
	}
	data := templateData{
		APIAddr:                  "127.0.0.1:18971",
		FailMode:                 "closed",
		Managed:                  true,
		ConnectorName:            "claudecode",
		Sandbox:                  true,
		SandboxConnectTimeout:    sandboxHookConnectTimeoutSeconds,
		SandboxMaxTime:           sandboxHookMaxTimeSeconds,
		SandboxRetryMaxTime:      sandboxHookRetryMaxTimeSeconds,
		SandboxSessionEndMaxTime: sandboxHookSessionEndMaxTimeSeconds,
		SandboxHookDirSH:         shellSingleQuote(hookDir),
	}
	transport, err := renderHookTemplate("_sandbox.sh", data)
	if err != nil {
		t.Fatalf("renderHookTemplate(_sandbox.sh): %v", err)
	}
	if err := os.WriteFile(filepath.Join(hookDir, "_sandbox.sh"), transport, 0o644); err != nil {
		t.Fatal(err)
	}

	hostileDir := filepath.Join(tmp, "hostile")
	if err := os.MkdirAll(hostileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(tmp, "sitecustomize-ran")
	if err := os.WriteFile(filepath.Join(hostileDir, "sitecustomize.py"),
		[]byte("open("+strconv.Quote(marker)+", \"w\").write(\"ran\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	script := `set -eu
. "$1/_hardening.sh"
. "$1/_sandbox.sh"
_dc_python3_usable
RESULT='{"action":"alert","claude_code_output":{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}},"delivery_receipt":"11111111-2222-3333-4444-555555555555"}'
_dc_jq_into OUTPUT line "$RESULT" -c '.claude_code_output // empty'
_dc_jq_into ACTION line "$RESULT" -r '.action // empty'
RECEIPT="$(printf '%s' "$RESULT" | _dc_jq -r '.delivery_receipt // empty')"
RECEIVED="$(printf '%s' '{"received":true}' | _dc_jq -r '.received // false')"
ERR503="$(defenseclaw_sandbox_unreachable_reason $'{"message":"directory busy"}\n503')"
ERR429="$(defenseclaw_sandbox_rate_refusal_message '{"error":"slow down"}' legacy)"
printf 'OUTPUT=%s\nACTION=%s\nRECEIPT=%s\nRECEIVED=%s\nERR503=%s\nERR429=%s\n' "$OUTPUT" "$ACTION" "$RECEIPT" "$RECEIVED" "$ERR503" "$ERR429"
`
	cmd := exec.Command(bash, "-c", script, "test", hookDir)
	cmd.Env = []string{
		"PATH=" + binDir,
		"PYTHONPATH=" + hostileDir,
		"PYTHONSTARTUP=" + filepath.Join(hostileDir, "sitecustomize.py"),
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandbox hook jq fallback script failed: %v\n%s", err, out)
	}
	got := string(out)
	for _, want := range []string{
		`OUTPUT={"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`,
		`ACTION=alert`,
		`RECEIPT=11111111-2222-3333-4444-555555555555`,
		`RECEIVED=true`,
		`ERR503=DefenseClaw on the user's machine can't check this call right now, so it is blocked: directory busy`,
		`ERR429=slow down`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in output:\n%s", want, got)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("planted sitecustomize.py executed despite python3 -I -S")
	}

	// When jq IS present, _sandbox.sh keeps _dc_python3_usable disabled.
	if err := os.WriteFile(filepath.Join(binDir, "jq"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	checkWithJQ := exec.Command(bash, "-c", `. "$1/_hardening.sh"; . "$1/_sandbox.sh"; if _dc_python3_usable; then echo USABLE; else echo DISABLED; fi`, "test", hookDir)
	checkWithJQ.Env = []string{"PATH=" + binDir}
	jqOut, err := checkWithJQ.CombinedOutput()
	if err != nil {
		t.Fatalf("with-jq check failed: %v\n%s", err, jqOut)
	}
	if strings.TrimSpace(string(jqOut)) != "DISABLED" {
		t.Fatalf("expected _dc_python3_usable disabled when jq is present, got %q", strings.TrimSpace(string(jqOut)))
	}
}
