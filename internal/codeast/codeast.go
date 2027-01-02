// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package codeast parses short programs that an agent passes to an
// interpreter (python -c, node -e, a script it just wrote) into syntax trees,
// under fixed limits.
//
// The input is untrusted. Every limit is a constant of this package, a parse
// that stops early says why, and only StopNone means that the tree covers the
// whole body. Nothing is decoded or started until the first Parse.
package codeast

import (
	"bytes"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"

	"github.com/defenseclaw/defenseclaw/third_party/gotreesitter/grammars"
)

const (
	// MaxBodyBytes is the largest body Parse reads.
	MaxBodyBytes = 64 << 10
	// MaxCallBytes is the most body bytes one tool call may send to Parse in
	// all. The caller counts them.
	MaxCallBytes = 256 << 10
	// MaxDepth is how many levels of code inside code a caller follows.
	MaxDepth = 4
	// MaxParseMemoryBytes replaces gotreesitter's default budget of 512 MiB for
	// each parse.
	MaxParseMemoryBytes = 32 << 20

	// The work limits decide first: they stop a parse at the same point on
	// every host, under every load. They are low enough that a valid body inside
	// them stays under MaxParseMemoryBytes, whose count also depends on the
	// buffers gotreesitter kept from earlier bodies. In about 9,900 source files
	// of up to MaxBodyBytes no file needed more than 20,000 iterations.
	maxParseIterations = 150_000
	maxParseNodes      = 150_000

	// maxPerlScanWork admits one line of 32 KiB, or 300 heredocs in a body of
	// 32 KiB; a heredoc byte costs about perlHeredocCost column bytes.
	maxPerlScanWork = 1 << 30
	perlHeredocCost = 100

	// parseTimeoutMicros backs up the work limits. Some scanners read the rest
	// of the body again at each token (an open /* or %q{ repeated thousands of
	// times), which no work limit counts. A dense valid body needs about a
	// quarter of this time on an idle host.
	parseTimeoutMicros = 1_000_000
)

// Language is a language Parse or a sibling parser of DefenseClaw reads.
type Language uint8

const (
	LangUnknown Language = iota
	LangPython
	LangJavaScript
	LangTypeScript
	LangTSX
	LangRuby
	LangPerl
	// LangPowerShell is recognized here and parsed by internal/pwshparse; Parse
	// returns StopUnsupported for it.
	LangPowerShell
	// LangPHP, LangLua, LangR and LangAwk are read by the lightweight
	// misc_interp extractor without extra Tree-sitter grammars; Parse returns
	// StopUnsupported for them.
	LangPHP
	LangLua
	LangR
	LangAwk
)

func (l Language) String() string {
	switch l {
	case LangPython:
		return "python"
	case LangJavaScript:
		return "javascript"
	case LangTypeScript:
		return "typescript"
	case LangTSX:
		return "tsx"
	case LangRuby:
		return "ruby"
	case LangPerl:
		return "perl"
	case LangPowerShell:
		return "powershell"
	case LangPHP:
		return "php"
	case LangLua:
		return "lua"
	case LangR:
		return "r"
	case LangAwk:
		return "awk"
	}
	return "unknown"
}

// StopReason says why a parse is not complete. The zero value is a
// complete parse.
type StopReason string

const (
	StopNone StopReason = ""
	// StopLimit: the body is over MaxBodyBytes, or the parse reached the
	// memory budget or a work limit.
	StopLimit StopReason = "limit"
	// StopTimeout: the wall-clock backstop ended the parse.
	StopTimeout StopReason = "timeout"
	// StopEncoding: the body holds a NUL byte or a bidirectional control.
	StopEncoding StopReason = "encoding"
	// StopSyntax: the grammar does not accept the whole body.
	StopSyntax StopReason = "syntax"
	// StopUnsupported: no grammar here for the language.
	StopUnsupported StopReason = "unsupported"
	// StopInternal: the grammar did not load or the parser panicked.
	StopInternal StopReason = "internal"
)

// Complete reports whether the tree covers the whole body without an error.
// A grammar can be laxer than the interpreter: TSX accepts <b></c>, and Perl an
// argument list that is never closed.
func (r StopReason) Complete() bool { return r == StopNone }

// interpreter maps a program name, without directory, .exe and version, to
// the language it reads when the file name does not say otherwise.
func interpreter(name string) Language {
	switch name {
	case "python", "pythonw", "pypy", "ipython":
		return LangPython
	case "node", "nodejs", "javascript", "js", "jsx":
		return LangJavaScript
	case "typescript", "ts", "ts-node", "deno", "bun":
		return LangTypeScript
	case "tsx":
		return LangTSX
	case "ruby", "jruby", "truffleruby", "irb":
		return LangRuby
	case "perl":
		return LangPerl
	case "powershell", "pwsh", "pwsh-preview", "powershell_ise":
		return LangPowerShell
	case "php":
		return LangPHP
	case "lua", "luajit":
		return LangLua
	case "r", "rscript":
		return LangR
	case "awk", "gawk", "mawk", "nawk":
		return LangAwk
	}
	return LangUnknown
}

func extensionLanguage(ext string) Language {
	switch ext {
	case ".py", ".pyw", ".pyi":
		return LangPython
	case ".js", ".mjs", ".cjs", ".jsx":
		return LangJavaScript
	case ".ts", ".mts", ".cts":
		return LangTypeScript
	case ".tsx":
		return LangTSX
	case ".rb", ".rake", ".gemspec", ".ru":
		return LangRuby
	case ".pl", ".pm":
		return LangPerl
	case ".ps1", ".psm1", ".psd1":
		return LangPowerShell
	case ".php":
		return LangPHP
	case ".lua":
		return LangLua
	case ".r":
		return LangR
	case ".awk":
		return LangAwk
	}
	return LangUnknown
}

// NormalizeLanguage names the language of a body from the program that runs
// it and the file it is in; either may be empty. The program decides, since
// python reads x.js as Python. A JavaScript runtime is the exception: it picks
// JavaScript, TypeScript or TSX by the file extension.
func NormalizeLanguage(program, file string) Language {
	byProgram := interpreter(programName(program))
	byFile := extensionLanguage(extension(file))
	switch {
	case byProgram == LangUnknown:
		return byFile
	case byProgram.ecmaScript() && byFile.ecmaScript():
		return byFile
	}
	return byProgram
}

func (l Language) ecmaScript() bool {
	return l == LangJavaScript || l == LangTypeScript || l == LangTSX
}

// baseName is the part after the last / or \, in lower case. Commands of a
// Windows agent reach a gateway on any OS, so path/filepath does not fit.
func baseName(path string) string {
	return strings.ToLower(path[strings.LastIndexAny(path, `/\`)+1:])
}

func extension(file string) string {
	base := baseName(file)
	if i := strings.LastIndexByte(base, '.'); i > 0 {
		return base[i:]
	}
	return ""
}

// programName strips the directory, .exe and a version (python3.13t, ruby3.2,
// perl5.36.0, node-20).
func programName(program string) string {
	base := strings.TrimSuffix(baseName(strings.TrimSpace(program)), ".exe")
	i := strings.IndexAny(base, "0123456789")
	if i <= 0 {
		return base
	}
	version := strings.TrimLeft(base[i:], "0123456789.")
	if version != "" && version != "t" && version != "d" { // free-threaded and debug builds of python
		return base
	}
	return strings.TrimSuffix(base[:i], "-")
}

var grammarLoads atomic.Int64

// GrammarLoads returns how many grammars Parse has loaded in this process. It
// stays 0 while the feature is off.
func GrammarLoads() int64 { return grammarLoads.Load() }

type loadedGrammar struct {
	lang *gotreesitter.Language
	err  error
}

func lazyGrammar(load func() (*gotreesitter.Language, error)) func() loadedGrammar {
	return sync.OnceValue(func() loadedGrammar {
		lang, err := load()
		if err == nil {
			grammarLoads.Add(1)
		}
		return loadedGrammar{lang, err}
	})
}

var (
	pythonGrammar     = lazyGrammar(grammars.Python)
	javaScriptGrammar = lazyGrammar(grammars.JavaScript)
	typeScriptGrammar = lazyGrammar(grammars.TypeScript)
	tsxGrammar        = lazyGrammar(grammars.TSX)
	rubyGrammar       = lazyGrammar(grammars.Ruby)
	perlGrammar       = lazyGrammar(grammars.Perl)
)

func grammarFor(lang Language) func() loadedGrammar {
	switch lang {
	case LangPython:
		return pythonGrammar
	case LangJavaScript:
		return javaScriptGrammar
	case LangTypeScript:
		return typeScriptGrammar
	case LangTSX:
		return tsxGrammar
	case LangRuby:
		return rubyGrammar
	case LangPerl:
		return perlGrammar
	}
	return nil
}

// Parse parses src. The tree is complete only with StopNone. With StopSyntax
// it is the parser's best effort, with ERROR or MISSING nodes; with any other
// reason it is nil. The caller releases a tree it gets.
//
// To walk a tree, read Node.Children once per node. TreeCursor.GotoNextSibling
// and Node.Child count from the first child each time, which is quadratic in a
// body of many short statements.
func Parse(lang Language, src []byte) (*gotreesitter.Tree, StopReason) {
	return parse(lang, src, parseTimeoutMicros)
}

func parse(lang Language, src []byte, timeoutMicros uint64) (tree *gotreesitter.Tree, stop StopReason) {
	grammar := grammarFor(lang)
	if grammar == nil {
		return nil, StopUnsupported
	}
	if stop := preflight(src); stop != StopNone {
		return nil, stop
	}
	if lang == LangPerl && perlScanWork(src) > maxPerlScanWork {
		return nil, StopLimit
	}
	// The body is untrusted and the parser is not ours: a panic in it must not
	// take the gateway down.
	defer func() {
		if recover() != nil {
			tree, stop = nil, StopInternal
		}
	}()
	g := grammar()
	if g.err != nil {
		return nil, StopInternal
	}
	tree, err := newParser(g.lang, timeoutMicros).Parse(src)
	if err != nil || tree == nil {
		return nil, StopInternal
	}
	if stop := treeStop(tree, src); stop != StopNone {
		if stop == StopSyntax {
			return tree, stop
		}
		tree.Release()
		return nil, stop
	}
	return tree, StopNone
}

// newParser sets every limit explicitly. An explicit memory budget and
// explicit work limits win over GOT_PARSE_MEMORY_BUDGET_MB and
// GOT_PARSE_NODE_LIMIT_SCALE; see CheckEnvironment.
func newParser(lang *gotreesitter.Language, timeoutMicros uint64) *gotreesitter.Parser {
	p := gotreesitter.NewParser(lang)
	p.SetMemoryBudgetBytes(MaxParseMemoryBytes)
	p.SetParseWorkLimits(gotreesitter.ParseWorkLimits{IterationLimit: maxParseIterations, NodeLimit: maxParseNodes})
	p.SetTimeoutMicros(timeoutMicros)
	return p
}

// preflight refuses a body before any parser work.
func preflight(src []byte) StopReason {
	if len(src) > MaxBodyBytes {
		return StopLimit
	}
	for i := 0; i < len(src); {
		if src[i] < utf8.RuneSelf {
			// A NUL ends the program for some interpreters and not for others.
			if src[i] == 0 {
				return StopEncoding
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(src[i:])
		// Bidirectional controls make code read differently from how it runs.
		if r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 {
			return StopEncoding
		}
		i += size
	}
	return StopNone
}

// perlScanWork estimates the bytes the Perl scanner reads again and again,
// which the parser's iteration count does not see. At a token it asks for the
// column, which counts the characters from the start of the line; and for each
// heredoc it may read the rest of the body to look for the end marker.
func perlScanWork(src []byte) int {
	work := bytes.Count(src, []byte("<<")) * len(src) * perlHeredocCost
	for line := range bytes.Lines(src) {
		work += len(line) * len(line)
	}
	return work
}

// treeStop decides whether tree covers all of src.
func treeStop(tree *gotreesitter.Tree, src []byte) StopReason {
	// RetryStopReason: a timeout in a recovery pass leaves ParseStopReason
	// "accepted", and the tree then depends on the load of the host.
	for _, reason := range []gotreesitter.ParseStopReason{tree.ParseStopReason(), tree.RetryStopReason()} {
		switch reason {
		case gotreesitter.ParseStopTimeout, gotreesitter.ParseStopCancelled:
			return StopTimeout
		case gotreesitter.ParseStopIterationLimit, gotreesitter.ParseStopNodeLimit,
			gotreesitter.ParseStopStackDepthLimit, gotreesitter.ParseStopMemoryBudget:
			return StopLimit
		}
	}
	root := tree.RootNode()
	if root == nil || tree.ParseStopReason() != gotreesitter.ParseStopAccepted {
		return StopSyntax
	}
	// HasError also covers a hidden missing token, which no walk visits. The
	// walk covers a node whose flag did not reach the root.
	if root.HasError() || hasErrorNode(root) {
		return StopSyntax
	}
	// A root may leave out white space at either end, and a leading byte
	// order mark; anything else it leaves out was not parsed.
	start, end := int(root.StartByte()), int(root.EndByte())
	if start > end || end > len(src) ||
		strings.Trim(strings.TrimPrefix(string(src[:start]), "\uFEFF"), asciiSpace) != "" ||
		strings.Trim(string(src[end:]), asciiSpace) != "" {
		return StopSyntax
	}
	return StopNone
}

const asciiSpace = " \t\r\n\f\v"

// hasErrorNode visits every node without recursion: the depth of the tree
// is the attacker's choice.
func hasErrorNode(root *gotreesitter.Node) bool {
	pending := []*gotreesitter.Node{root}
	for len(pending) > 0 {
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if n == nil || n.IsError() || n.IsMissing() {
			return true
		}
		pending = append(pending, n.Children()...)
	}
	return false
}

// environmentPrefixes are the prefixes of the variables gotreesitter reads.
var environmentPrefixes = []string{"GOT_", "GTS_", "GOTREESITTER_"}

// CheckEnvironment returns the sorted names of the gotreesitter variables set
// in this process. They are debug and tuning switches of that library, not
// DefenseClaw settings.
//
// None of them can raise a limit of this package, because newParser sets each
// limit itself. GOT_PARSE_MEMORY_HARD_CEILING_MB, a second limit, can only stop a
// parse sooner, which Parse reports as StopLimit. Others make the library write
// diagnostics, so a caller that turns this package on should report the names.
func CheckEnvironment() []string {
	return gotreesitterVariables(os.Environ())
}

func gotreesitterVariables(environ []string) []string {
	var names []string
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		for _, prefix := range environmentPrefixes {
			if strings.HasPrefix(strings.ToUpper(name), prefix) {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	return names
}
