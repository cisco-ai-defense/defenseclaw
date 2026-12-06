// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// loginShellLinkedWriteTwinRequest reads one static, absolute tee target in a
// Bash login-shell body. Startup files can execute first, so this reading may
// only raise the outer verdict. Its narrow form keeps startup-dependent
// relative paths and arbitrary shell bodies outside the inference.
func loginShellLinkedWriteTwinRequest(request trustedActionRequest) (trustedActionRequest, bool) {
	if runtime.GOOS != "windows" || request.raiseOnlyReading ||
		request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return trustedActionRequest{}, false
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known || len(command) > 64<<10 {
		return trustedActionRequest{}, false
	}
	file, parsed := shellparse.Parse(command)
	if !parsed || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 ||
		file.Stmts[0].Negated || file.Stmts[0].Background {
		return trustedActionRequest{}, false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 3 || call.Args[0].Lit() != "bash" {
		return trustedActionRequest{}, false
	}
	start, end := int(call.Args[1].Pos().Offset()), int(call.Args[1].End().Offset())
	if start < 0 || end > len(command) || command[start:end] != "-lc" {
		return trustedActionRequest{}, false
	}
	body, static := loginShellLiteralBody(call.Args[2])
	if !static {
		return trustedActionRequest{}, false
	}
	inner, parsed := shellparse.Parse(body)
	if !parsed || len(inner.Stmts) != 1 || len(inner.Stmts[0].Redirs) != 0 ||
		inner.Stmts[0].Negated || inner.Stmts[0].Background {
		return trustedActionRequest{}, false
	}
	writer, ok := inner.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(writer.Assigns) != 0 || len(writer.Args) != 2 || writer.Args[0].Lit() != "tee" {
		return trustedActionRequest{}, false
	}
	target := writer.Args[1].Lit()
	if !strings.HasPrefix(target, "/") || !strings.Contains(target, "/../") {
		return trustedActionRequest{}, false
	}
	twin := bashReadingRequest(request, command, command[:start]+"-c"+command[end:])
	twin.raiseOnlyReading = true
	return twin, true
}

func loginShellLiteralBody(word *syntax.Word) (string, bool) {
	if word == nil || len(word.Parts) != 1 {
		return "", false
	}
	switch part := word.Parts[0].(type) {
	case *syntax.SglQuoted:
		return part.Value, part.Value != ""
	case *syntax.DblQuoted:
		var body strings.Builder
		for _, child := range part.Parts {
			literal, ok := child.(*syntax.Lit)
			if !ok {
				return "", false
			}
			body.WriteString(literal.Value)
		}
		return body.String(), body.Len() != 0
	}
	return "", false
}
