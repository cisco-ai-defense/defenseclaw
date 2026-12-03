// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// ProvedLiteralPOSIXStdinProgram reads only a complete, two-stage literal
// echo/printf pipeline into a bare POSIX shell. All other stdin sources keep
// the caller's unknown reading.
func ProvedLiteralPOSIXStdinProgram(command string) (string, bool) {
	pipe, ok := literalPOSIXStdinPipe(command)
	if !ok {
		return "", false
	}
	left, right := pipe.X, pipe.Y
	if left == nil || right == nil || left.Negated || left.Background || right.Negated || right.Background ||
		len(left.Redirs) != 0 || len(right.Redirs) != 0 {
		return "", false
	}
	word := simpleEchoWord(left)
	sink, ok := right.Cmd.(*syntax.CallExpr)
	if word == nil || !ok || len(sink.Assigns) != 0 || len(sink.Args) != 1 {
		return "", false
	}
	// PowerShell and POSIX agree on a single quoted literal with no inner
	// quote. PowerShell's doubled '' and POSIX adjacent quotes differ; a
	// POSIX parse of that source cannot certify the bytes PowerShell prints.
	start, end := int(word.Pos().Offset()), int(word.End().Offset())
	if start < 0 || end > len(command) || end-start < 2 || command[start] != '\'' ||
		command[end-1] != '\'' || strings.Contains(command[start+1:end-1], "'") {
		return "", false
	}
	program, ok := simpleStaticWord(sink.Args[0], nil)
	if !ok || program != "sh" && program != "bash" {
		return "", false
	}
	// StaticScriptWord rejects parameter, command and arithmetic expansion.
	body, ok := simpleStaticScriptWord(word, nil)
	if !ok || strings.TrimSpace(body) == "" {
		return "", false
	}
	rewritten, read, caps, unread, _, _ := RunTimeShellTwinReading(command)
	if !read || unread || caps.Any() || rewritten == command || rewritten == "" {
		return "", false
	}
	return rewritten, true
}

// MayPOSIXStdinProgram is the conservative outer shape of a pipeline into
// a bare POSIX shell. It also catches sources whose PowerShell quote or stdin
// redirection cannot be proved by ProvedLiteralPOSIXStdinProgram.
func MayPOSIXStdinProgram(command string) bool {
	pipe, ok := literalPOSIXStdinPipe(command)
	if !ok || pipe.Y == nil {
		return false
	}
	sink, ok := pipe.Y.Cmd.(*syntax.CallExpr)
	if !ok || len(sink.Assigns) != 0 || len(sink.Args) != 1 {
		return false
	}
	program, ok := simpleStaticWord(sink.Args[0], nil)
	return ok && (program == "sh" || program == "bash")
}

func literalPOSIXStdinPipe(command string) (*syntax.BinaryCmd, bool) {
	file, ok := shellparse.Parse(command)
	if !ok || len(file.Stmts) != 1 || file.Stmts[0].Negated || file.Stmts[0].Background || len(file.Stmts[0].Redirs) != 0 {
		return nil, false
	}
	pipe, ok := file.Stmts[0].Cmd.(*syntax.BinaryCmd)
	return pipe, ok && pipe.Op == syntax.Pipe
}
