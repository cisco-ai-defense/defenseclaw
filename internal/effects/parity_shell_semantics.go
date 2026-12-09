// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

const maxParityBraceWords = maxBraceWords

// paritySedBackupPath returns the GNU sed backup target path for file and
// suffix. When suffix contains "*", GNU sed substitutes file for every "*";
// otherwise it appends suffix to file (GAP-0414).
func paritySedBackupPath(file, suffix string) string {
	if suffix == "" {
		return ""
	}
	if strings.Contains(suffix, "*") {
		return strings.ReplaceAll(suffix, "*", file)
	}
	return file + suffix
}

// parityParseCurlSendFile extracts a local file path from a curl data/form
// argument value: supports @file, name@file (--data-urlencode x@file),
// field=@file (-F f=@file), and field=<file (-F f=<file).
func parityParseCurlSendFile(val string) (string, bool) {
	if at := strings.LastIndex(val, "@"); at >= 0 {
		pth := val[at+1:]
		if semi := strings.IndexByte(pth, ';'); semi >= 0 {
			pth = pth[:semi]
		}
		if pth != "" {
			return pth, true
		}
	}
	if idx := strings.Index(val, "=<"); idx >= 0 {
		pth := val[idx+2:]
		if semi := strings.IndexByte(pth, ';'); semi >= 0 {
			pth = pth[:semi]
		}
		if pth != "" {
			return pth, true
		}
	}
	return "", false
}

// parityExpandBraceWords expands a POSIX brace list or integer/character range
// with bash-accurate zero-padding and signed step semantics (GAP-0431) up to
// maxParityBraceWords. Returns (nil, false) when arg has no brace expansion or
// exceeds the cap.
func parityExpandBraceWords(arg *syntax.Word) ([]*syntax.Word, bool) {
	if arg == nil || (!strings.Contains(arg.Lit(), "{") && !wordLitHasBrace(arg)) {
		return nil, false
	}
	if shellparse.BraceFieldsTooLarge(arg) {
		return nil, false
	}
	split := *arg
	if !syntax.SplitBraces(&split) || !parityHasBraceExp(split.Parts) {
		return parityExpandLiteralCommaBraces(arg)
	}
	var out []*syntax.Word
	var visit func(parts []syntax.WordPart) bool
	visit = func(parts []syntax.WordPart) bool {
		if len(out) > maxParityBraceWords {
			return false
		}
		for i, part := range parts {
			brace, ok := part.(*syntax.BraceExp)
			if !ok {
				continue
			}
			add := func(mid []syntax.WordPart) bool {
				next := make([]syntax.WordPart, 0, len(parts)-1+len(mid))
				next = append(next, parts[:i]...)
				next = append(next, mid...)
				next = append(next, parts[i+1:]...)
				return visit(next)
			}
			if !brace.Sequence {
				for _, elem := range brace.Elems {
					if !add(elem.Parts) {
						return false
					}
				}
				return true
			}
			elems, ok := parityExpandRangeBrace(brace)
			if !ok {
				return false
			}
			for _, v := range elems {
				if !add([]syntax.WordPart{&syntax.Lit{Value: v}}) {
					return false
				}
			}
			return true
		}
		w := &syntax.Word{Parts: slices.Clone(parts)}
		out = append(out, w)
		return len(out) <= maxParityBraceWords
	}
	if !visit(split.Parts) || len(out) < 2 || len(out) > maxParityBraceWords {
		return nil, false
	}
	return out, true
}

func parityHasBraceExp(parts []syntax.WordPart) bool {
	for _, p := range parts {
		if _, ok := p.(*syntax.BraceExp); ok {
			return true
		}
	}
	return false
}

func parityPaddedNumber(value string) bool {
	value = strings.TrimPrefix(value, "-")
	return len(value) > 1 && value[0] == '0'
}

func parityExpandRangeBrace(brace *syntax.BraceExp) ([]string, bool) {
	if brace == nil || !brace.Sequence || len(brace.Elems) < 2 {
		return nil, false
	}
	fromText, toText := brace.Elems[0].Lit(), brace.Elems[1].Lit()
	from, fromErr := strconv.Atoi(fromText)
	to, toErr := strconv.Atoi(toText)
	chars := fromErr != nil || toErr != nil
	if chars {
		if len(fromText) != 1 || len(toText) != 1 {
			return nil, false
		}
		from, to = int(fromText[0]), int(toText[0])
	}
	upward := from <= to
	step := 1
	if !upward {
		step = -1
	}
	if len(brace.Elems) > 2 {
		v, err := strconv.Atoi(brace.Elems[2].Lit())
		if err != nil || v == 0 {
			return nil, false
		}
		if v < 0 {
			v = -v
			if v < 0 {
				return nil, false
			}
		}
		step = v
		if !upward {
			step = -step
		}
	}
	width := max(len(fromText), len(toText))
	pad := !chars && (parityPaddedNumber(fromText) || parityPaddedNumber(toText))
	var out []string
	for n := from; ; {
		if upward && n > to || !upward && n < to {
			break
		}
		if len(out) >= maxParityBraceWords {
			return nil, false
		}
		var val string
		if chars {
			val = string(rune(n))
		} else {
			val = strconv.Itoa(n)
			if pad {
				sign := ""
				if strings.HasPrefix(val, "-") {
					sign, val = "-", val[1:]
				}
				val = sign + strings.Repeat("0", max(0, width-len(sign)-len(val))) + val
			}
		}
		out = append(out, val)
		if n == to {
			break
		}
		next := n + step
		if next == n || (upward && next < n) || (!upward && next > n) {
			return nil, false
		}
		n = next
	}
	return out, len(out) > 0
}

// parityNormalizeWindowsMSYSPath converts a Git Bash MSYS drive path
// (/c/Users/...) to a canonical Windows drive path (C:/Users/...) when
// evaluating a file tool under FlavorWindows.
func parityNormalizeWindowsMSYSPath(p string, o Options) string {
	if o.flavor() != FlavorWindows || len(p) < 3 || p[0] != '/' || p[2] != '/' {
		return p
	}
	d := p[1]
	if (d >= 'a' && d <= 'z') || (d >= 'A' && d <= 'Z') {
		return strings.ToUpper(string(d)) + ":" + p[2:]
	}
	return p
}

// parityIsGrepFileTool reports whether tool is a native content-search tool
// (Grep) whose path argument reads the named file or directory.
func parityIsGrepFileTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "grep", "ripgrep", "grep_search":
		return true
	}
	return false
}

// parityExtractGrepTool extracts a native Grep tool call as KindRead (Shown)
// on its path target(s), without flagging Grep-specific options (pattern,
// output_mode, glob, type) as unknown keys. A Grep call without a path stays
// clean.
func parityExtractGrepTool(call Call, o Options) Result {
	res := Result{Surface: SurfaceFileTool, Flavor: o.flavor(), Dialect: DialectNone}
	m := decodeArgs(call.Args)
	pathVals := distinctStringsFold(m, "path", "file_path", "filepath", "filename", "file", "target")
	if len(pathVals) == 0 {
		return res
	}
	for _, pathVal := range pathVals {
		normPath := parityNormalizeWindowsMSYSPath(pathVal, o)
		e := Effect{
			Kind:        KindRead,
			RoleState:   RoleStateKnown,
			TargetState: TargetStateKnown,
			Shown:       true,
			Target:      Target{Type: TargetPath, Spelling: cap4k(pathVal), Flavor: o.flavor(), Link: LinkNotChecked},
			Origin:      Origin{Surface: SurfaceFileTool, Command: 1, Program: call.Tool},
		}
		placeTarget(&e, normPath, o)
		res.Effects = append(res.Effects, e)
	}
	return res
}

// parityExpandLiteralCommaBraces expands unquoted literal comma braces such as
// {README.md,../.ssh/authorized_keys} where an element contains ".." (which
// causes syntax.SplitBraces to reject the group as a malformed sequence).
func parityExpandLiteralCommaBraces(arg *syntax.Word) ([]*syntax.Word, bool) {
	lit := arg.Lit()
	if lit == "" || !strings.Contains(lit, "{") || !strings.Contains(lit, ",") || strings.Contains(lit, `\`) {
		return nil, false
	}
	expanded, ok := parityExpandLitBraceStrings(lit)
	if !ok || len(expanded) < 2 || len(expanded) > maxParityBraceWords {
		return nil, false
	}
	out := make([]*syntax.Word, 0, len(expanded))
	for _, s := range expanded {
		out = append(out, &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: s}}})
	}
	return out, true
}

func parityExpandLitBraceStrings(s string) ([]string, bool) {
	open := strings.IndexByte(s, '{')
	if open < 0 {
		return []string{s}, true
	}
	depth, closeIdx := 0, -1
	var commas []int
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				closeIdx = i
			}
		case ',':
			if depth == 1 {
				commas = append(commas, i)
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx < 0 || len(commas) == 0 {
		return nil, false
	}
	prefix, suffix := s[:open], s[closeIdx+1:]
	var alts []string
	start := open + 1
	for _, c := range commas {
		alts = append(alts, s[start:c])
		start = c + 1
	}
	alts = append(alts, s[start:closeIdx])
	var out []string
	for _, alt := range alts {
		cand := prefix + alt + suffix
		if strings.Contains(cand, "{") && strings.Contains(cand, ",") {
			sub, ok := parityExpandLitBraceStrings(cand)
			if !ok {
				return nil, false
			}
			out = append(out, sub...)
		} else {
			out = append(out, cand)
		}
		if len(out) > maxParityBraceWords {
			return nil, false
		}
	}
	return out, true
}
