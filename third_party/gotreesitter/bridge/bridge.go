// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package defenseclawbridge gives the vendored grammar package the four
// functions of gotreesitter's internal/scanmode package that the scanner ports
// call. It holds no logic.
//
// The parser core serves a grammar only when the type of its external scanner
// is registered in internal/scanmode; for any other scanner it falls back,
// without an error, to the older engine, which builds different trees for
// some valid programs and is slower. Go allows an import of an internal
// package only below the path of its parent, so this package is a small module
// of its own whose path is below github.com/odvcencio/gotreesitter; the root
// go.mod replaces it with this directory. It is not an upstream package.
package defenseclawbridge

import "github.com/odvcencio/gotreesitter/internal/scanmode"

// Flag is the payload of a scanner without state that has a C-faithful mode.
type Flag = scanmode.Flag

// RegisterScanner records a scanner type the parser core may serve.
func RegisterScanner(scanner, payload any, needsMode bool, snapshot func(any) (any, []byte, bool), sameConfig ...func(any, any) bool) {
	scanmode.RegisterScanner(scanner, payload, needsMode, snapshot, sameConfig...)
}

// Of reports whether payload is a *Flag with the mode on.
func Of(payload any) bool { return scanmode.Of(payload) }

// AtEOF reports whether the lexer is at the end of the input.
func AtEOF(lexer interface{ Lookahead() rune }) bool { return scanmode.AtEOF(lexer) }

// CLookahead returns the lookahead as a C scanner sees it.
func CLookahead(lexer interface{ Lookahead() rune }) int32 { return scanmode.CLookahead(lexer) }

// AtRangeStart reports whether the lexer is at the start of an included range.
func AtRangeStart(lexer any) bool { return scanmode.AtRangeStart(lexer) }
