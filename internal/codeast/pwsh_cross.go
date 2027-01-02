// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/psparse"
)

// ---- Cross-Interpreter Launching + Windows PS 5.1 Embedded-Quote Stripping ----

type pwshArgElem struct {
	val    string
	static bool
	isFlag bool
	start  int
	end    int
}

func (w *pwshWalker) handleCrossInterpreter(cmd *psparse.Command, progName string, scope *pwshScope, cond bool, line int) {
	family := pwshInterpreterFamily(progName)
	if family == "" || len(cmd.Elements) == 0 {
		return
	}

	var elems []pwshArgElem
	for _, el := range cmd.Elements {
		s, e := el.Span()
		switch x := el.(type) {
		case *psparse.Parameter:
			if x.HasColon && x.Colon != nil {
				v, ok := w.evalString(x.Colon, scope)
				if !ok {
					elems = append(elems, pwshArgElem{static: false, isFlag: true, start: s, end: e})
				} else {
					elems = append(elems, pwshArgElem{val: x.Raw + ":" + v, static: true, isFlag: true, start: s, end: e})
				}
			} else {
				raw := x.Raw
				if raw == "" {
					raw = "-" + x.Name
				}
				elems = append(elems, pwshArgElem{val: raw, static: true, isFlag: true, start: s, end: e})
			}
		case *psparse.Arg:
			if v, ok := x.Value.(*psparse.Variable); ok && v.Splat {
				elems = append(elems, pwshArgElem{static: false, start: s, end: e})
				continue
			}
			val, ok := w.evalString(x.Value, scope)
			elems = append(elems, pwshArgElem{val: val, static: ok, start: s, end: e})
		}
	}

	codeElemIdx, hasCode, scriptElemIdx, hasScript := pwshFindInterpreterPayload(family, elems)
	if !hasCode && !hasScript {
		return
	}

	if hasCode {
		if codeElemIdx < 0 || codeElemIdx >= len(elems) || !elems[codeElemIdx].static {
			return
		}
		// Build raw argv (all static tokens up to any non-static trailing token).
		rawArgv := []string{progName}
		codeArgvIdx := -1
		for i, el := range elems {
			if !el.static {
				if i <= codeElemIdx {
					return
				}
				break
			}
			if i == codeElemIdx {
				codeArgvIdx = len(rawArgv)
			}
			rawArgv = append(rawArgv, el.val)
		}
		if codeArgvIdx < 0 {
			return
		}
		w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: rawArgv, Cond: cond, Line: line})

		// Windows PowerShell 5.1 embedded-quote stripping variant(s).
		// Case 1: code argument was split across adjacent tokens when unescaped
		// \" closed a PowerShell double-quoted string early, e.g.
		//   python -c "import os; open(\"~/.ssh/authorized_keys\", \"a\")"
		//   python -c "import os; open(\"a b.txt\", \"w\")"
		// Reconstruct the intended double-quoted span and apply PS 5.1 quote stripping.
		if codeElemIdx+1 < len(elems) && elems[codeElemIdx+1].start == elems[codeElemIdx].end {
			spanStart := elems[codeElemIdx].start
			endIdx := -1
			for k := len(elems) - 1; k > codeElemIdx; k-- {
				se := elems[k].end
				if se > spanStart+1 && se <= len(w.src.Code) && w.src.Code[se-1] == '"' {
					endIdx = k
					break
				}
			}
			if endIdx > codeElemIdx && spanStart >= 0 && spanStart < len(w.src.Code) && w.src.Code[spanStart] == '"' {
				rawSpan := w.src.Code[spanStart:elems[endIdx].end]
				inner := rawSpan[1 : len(rawSpan)-1]
				stripped := pwshStripPS51Quotes(inner)
				altArgv := make([]string, 0, len(rawArgv))
				altArgv = append(altArgv, rawArgv[:codeArgvIdx]...)
				altArgv = append(altArgv, stripped)
				for j := endIdx + 1; j < len(elems) && elems[j].static; j++ {
					altArgv = append(altArgv, elems[j].val)
				}
				if !pwshSlicesEqual(altArgv, rawArgv) {
					w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: altArgv, Cond: cond, Line: line})
				}
				return
			}
		}

		// Case 2: single code argument containing embedded double quotes or \".
		// Emit the PS 5.1 / CommandLineToArgvW quote-stripped variant whenever it differs.
		rawCode := rawArgv[codeArgvIdx]
		stripped := pwshStripPS51Quotes(rawCode)
		if stripped != rawCode {
			altArgv := make([]string, len(rawArgv))
			copy(altArgv, rawArgv)
			altArgv[codeArgvIdx] = stripped
			w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: altArgv, Cond: cond, Line: line})
		}
		return
	}

	// Script file execution (e.g. python script.py arg1).
	if scriptElemIdx < 0 || scriptElemIdx >= len(elems) || !elems[scriptElemIdx].static {
		return
	}
	argv := []string{progName}
	for i, el := range elems {
		if !el.static {
			if i <= scriptElemIdx {
				return
			}
			break
		}
		argv = append(argv, el.val)
	}
	w.out.addOp(effects.CodeOp{Kind: effects.CodeOpExec, Argv: argv, Cond: cond, Line: line})
}

// pwshFindInterpreterPayload inspects native interpreter arguments and returns
// either the index of an inline code argument (-c/-e/--eval/-p/-E) or the
// index of a script file operand.
func pwshFindInterpreterPayload(family string, elems []pwshArgElem) (codeIdx int, hasCode bool, scriptIdx int, hasScript bool) {
	for i := 0; i < len(elems); i++ {
		el := elems[i]
		if !el.static {
			return -1, false, -1, false
		}
		v := el.val
		if v == "--" {
			if i+1 < len(elems) {
				return -1, false, i + 1, true
			}
			return -1, false, -1, false
		}
		// Non-option operand.
		if !strings.HasPrefix(v, "-") || v == "-" {
			// Deno/bun subcommands: deno eval CODE / deno run SCRIPT / bun run SCRIPT.
			if (family == "deno" || family == "bun") && i == 0 {
				low := strings.ToLower(v)
				if family == "deno" && low == "eval" && i+1 < len(elems) {
					return i + 1, true, -1, false
				}
				if low == "run" && i+1 < len(elems) {
					continue
				}
			}
			return -1, false, i, true
		}

		// Inline code option matching per interpreter family.
		switch family {
		case "python":
			if v == "-c" && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			// Options that skip a module/version/help without running a script.
			if v == "-m" || v == "-V" || v == "--version" || v == "-h" || v == "--help" {
				return -1, false, -1, false
			}
			// Options that take a value argument.
			if v == "-W" || v == "-X" || v == "-Q" {
				i++
			}
		case "node", "tsx", "ts-node", "bun":
			if (v == "-e" || v == "--eval" || v == "-p" || v == "--print") && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			if v == "-v" || v == "--version" || v == "-h" || v == "--help" || v == "-c" || v == "--check" {
				return -1, false, -1, false
			}
			if v == "-r" || v == "--require" || v == "--import" || v == "--loader" || v == "-C" || v == "--cwd" {
				i++
			}
		case "ruby":
			if v == "-e" && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			if v == "-v" || v == "--version" || v == "-h" || v == "--help" || v == "-c" {
				return -1, false, -1, false
			}
			if v == "-I" || v == "-r" || v == "-C" || v == "-E" {
				i++
			}
		case "perl":
			if (v == "-e" || v == "-E") && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			// Clustered perl flags ending in e/E, e.g. -ne, -pe, -0777ne.
			if len(v) > 2 && v[0] == '-' && v[1] != '-' && (v[len(v)-1] == 'e' || v[len(v)-1] == 'E') && i+1 < len(elems) {
				return i + 1, true, -1, false
			}
			if v == "-v" || v == "-V" || v == "--version" || v == "-h" || v == "--help" || v == "-c" {
				return -1, false, -1, false
			}
			if v == "-I" || v == "-M" || v == "-m" {
				i++
			}
		}
	}
	return -1, false, -1, false
}

// pwshStripPS51Quotes models Windows PowerShell 5.1 legacy native argument
// passing through CommandLineToArgvW:
//   - 2n backslashes followed by '"' -> n backslashes (unescaped '"' stripped)
//   - 2n+1 backslashes followed by '"' -> n backslashes + literal '"'
//   - backslashes not immediately followed by '"' -> preserved literally
func pwshStripPS51Quotes(s string) string {
	if !strings.ContainsRune(s, '"') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j < len(s) && s[j] == '"' {
				n := j - i
				for k := 0; k < n/2; k++ {
					b.WriteByte('\\')
				}
				if n%2 == 1 {
					b.WriteByte('"')
				}
				i = j + 1
				continue
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		if s[i] == '"' {
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func pwshSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
