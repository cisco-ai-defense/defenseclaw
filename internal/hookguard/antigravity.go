// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookguard

import (
	"encoding/json"
	"fmt"
	"io"
)

// Antigravity on Windows tokenizes its registered hook command on whitespace
// and runs the binary directly without a shell:
//
//	C:\Users\<u>\.local\bin\defenseclaw-hook.exe hook --connector antigravity --event <Event>
//
// Running the native binary directly avoids the PowerShell -EncodedCommand
// wrapper that antivirus command-line scanners flag as malicious (#1553). On
// PreToolUse, the only event Antigravity can block, per-user Setup starts this
// guard program instead when the guard sits beside the launcher:
//
//	C:\Users\<u>\.local\bin\defenseclaw-hook-guard.exe launcher-guard-antigravity PreToolUse hook --connector antigravity --event PreToolUse
//
// The guard starts defenseclaw-hook.exe beside it with `hook --connector
// antigravity --event <Event>` and passes stdin, stdout, stderr and exit code
// through. When the launcher cannot start, or ends with a Windows exception
// status, it writes the Antigravity sentence on stderr and, for PreToolUse,
// Antigravity's deny JSON on stdout with exit 0 (rel-1-0-6 GAP-0676).

// AntigravitySubcommand is the first argument of the Antigravity guard argv.
const AntigravitySubcommand = "launcher-guard-antigravity"

// AntigravityBlockEvent reports an event whose Antigravity guard answers a
// launcher that cannot start with a block: only PreToolUse can deny tool calls.
func AntigravityBlockEvent(event string) bool {
	return event == "PreToolUse"
}

// AntigravityBlock returns Antigravity's deny JSON for a launcher that cannot
// start on event, or nil when event has no blocking answer.
func AntigravityBlock(event, message string) []byte {
	if !AntigravityBlockEvent(event) {
		return nil
	}
	body, _ := json.Marshal(map[string]any{"decision": "deny", "reason": message})
	return body
}

// AntigravityArgv returns the launcher's hook argv and the event of the
// Antigravity guard argv, its arguments after the program name:
//
//	launcher-guard-antigravity <Event> hook --connector antigravity --event <Event>
//
// The event is a bare token (letters, digits, '.', '_', '-') and must match
// the --event argument passed to the launcher.
func AntigravityArgv(args []string) (hookArgs []string, event string, ok bool) {
	if len(args) != 7 || args[0] != AntigravitySubcommand || !bareToken(args[1]) ||
		args[2] != "hook" || args[3] != "--connector" || args[4] != "antigravity" ||
		args[5] != "--event" || args[6] != args[1] {
		return nil, "", false
	}
	return append([]string(nil), args[2:]...), args[1], true
}

// RunAntigravity runs launcher with hookArgs and passes its stdin, stdout,
// stderr and exit code through. When the launcher cannot start, or ends with
// a Windows exception status, it writes the Antigravity sentence on stderr
// and, for a block event (AntigravityBlockEvent), Antigravity's deny JSON on
// stdout with exit 0; any other event writes only stderr and exits 0.
func RunAntigravity(launcher string, hookArgs []string, event string, stdin io.Reader, stdout, stderr io.Writer) int {
	code, started, missing := runSiblingLauncher(launcher, hookArgs, stdin, stdout, stderr)
	if started {
		return code
	}
	message := LauncherMessage("Antigravity", missing)
	fmt.Fprintln(stderr, message)
	if block := AntigravityBlock(event, message); len(block) > 0 {
		fmt.Fprintln(stdout, string(block))
	}
	return 0
}
