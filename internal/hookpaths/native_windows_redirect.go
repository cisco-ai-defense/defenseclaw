// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// NativeWindowsRedirectOperands retains the literal native drive spelling of
// direct redirects. The ordinary writer readers also evaluate the shell's
// unquoted spelling; the outage check must consider both interpretations.
func NativeWindowsRedirectOperands(command string) []string {
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	var targets []string
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut, syntax.DplOut:
			default:
				continue
			}
			if redirect.Word == nil {
				continue
			}
			if value, known := nativeWindowsStaticWord(redirect.Word.Parts); known &&
				filepath.IsAbs(value) && filepath.VolumeName(value) != "" {
				targets = append(targets, value)
			}
		}
		return true
	})
	return targets
}

func nativeWindowsStaticWord(parts []syntax.WordPart) (string, bool) {
	var out strings.Builder
	for _, item := range parts {
		switch part := item.(type) {
		case *syntax.Lit:
			out.WriteString(part.Value)
		case *syntax.SglQuoted:
			if part.Dollar {
				return "", false
			}
			out.WriteString(part.Value)
		case *syntax.DblQuoted:
			value, known := nativeWindowsStaticWord(part.Parts)
			if !known {
				return "", false
			}
			out.WriteString(value)
		default:
			return "", false
		}
	}
	return out.String(), true
}
