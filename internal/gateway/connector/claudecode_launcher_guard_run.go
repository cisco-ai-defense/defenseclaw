// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"io"
	"os"

	"github.com/defenseclaw/defenseclaw/internal/connectorsurface"
	"github.com/defenseclaw/defenseclaw/internal/hookguard"
)

// ClaudeCodeGatewayPreToolGuard answers a start of defenseclaw-gateway.exe as
// the one-line install's Windows Claude Code launcher guard: the
// launcher-guard argv runs the launcher through the shared hook guard,
// and on Windows a start without arguments and a Cursor event on stdin (Cursor
// runs an imported handler's command without its args, GAP-1011) gets no
// answer, exit 0. handled is false for every other start, which the gateway
// runs as before.
func ClaudeCodeGatewayPreToolGuard(goos string, args []string, stdin *os.File, stdout, stderr io.Writer) (code int, handled bool) {
	if launcher, hookArgs, event, wrapped, open, ok := hookguard.ParseInvocationMode(args); ok {
		return hookguard.RunEventMode(launcher, hookArgs, event, wrapped, open, stdin, stdout, stderr), true
	}
	if goos == "windows" {
		if dataDir, launcher, event, ok := hookguard.CoworkArgv(args); ok {
			return hookguard.RunCowork(dataDir, launcher, event, stdin, stdout, stderr), true
		}
	}
	if goos == "windows" && len(args) == 0 && StdinIsPiped(stdin) && IsCursorHookEvent(stdin) {
		return 0, true
	}
	return 0, false
}

// StdinIsPiped reports a stdin that is a pipe or file, not a console.
func StdinIsPiped(stdin *os.File) bool {
	return connectorsurface.StdinIsPiped(stdin)
}

// IsCursorHookEvent reports whether r holds one JSON object with a top-level
// cursor_version string, the marker of every Cursor hook event.
func IsCursorHookEvent(r io.Reader) bool {
	return connectorsurface.IsCursorHookEvent(r)
}
