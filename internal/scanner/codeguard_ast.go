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

package scanner

import "sync/atomic"

// codeGuardASTMaxFileBytes caps the file size read into memory for AST-backed
// CodeGuard scanning. Larger files stream line-by-line with regex fallback so
// memory stays bounded.
const codeGuardASTMaxFileBytes = 1 << 20

// CodeGuardASTFinding is one finding reported by an AST-backed CodeGuard
// analyzer for a builtin rule.
type CodeGuardASTFinding struct {
	RuleID      string
	Line        int    // 1-based line number
	Description string // trimmed source line
}

// CodeGuardASTResult is the outcome of an AST-backed CodeGuard analysis.
// When Handled is false, CodeGuard falls back to line-by-line regex scanning
// across all rules (fail-closed).
type CodeGuardASTResult struct {
	Handled        bool
	ASTBackedRules map[string]bool // builtin rule IDs owned by AST for this file when Handled == true
	Findings       []CodeGuardASTFinding
}

// CodeGuardASTAnalyzer analyzes source code for a given file extension.
type CodeGuardASTAnalyzer func(ext, content string) CodeGuardASTResult

var codeGuardASTAnalyzer atomic.Pointer[CodeGuardASTAnalyzer]

// RegisterCodeGuardASTAnalyzer installs (or clears, when fn is nil) the
// optional AST-backed CodeGuard analyzer. Kept behind a function pointer so
// internal/scanner never links internal/codeast or Tree-sitter grammars into
// lightweight hook binaries.
func RegisterCodeGuardASTAnalyzer(fn CodeGuardASTAnalyzer) {
	if fn == nil {
		codeGuardASTAnalyzer.Store(nil)
		return
	}
	codeGuardASTAnalyzer.Store(&fn)
}

func loadCodeGuardASTAnalyzer() CodeGuardASTAnalyzer {
	if p := codeGuardASTAnalyzer.Load(); p != nil {
		return *p
	}
	return nil
}

// builtinRuleByID returns the builtin CodeGuard rule matching id.
func builtinRuleByID(id string) (rule, bool) {
	for _, candidate := range builtinRules {
		if candidate.id == id {
			return candidate, true
		}
	}
	return rule{}, false
}
