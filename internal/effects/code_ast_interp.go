// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import "strings"

// The argument grammars of the interpreters the second pass reads. They answer
// one question: which word of the argv is the program (inline code, standard
// input or a script file), and which words are the program's own arguments.
// Everything here runs only when Options.codeASTOn.

type codeKind uint8

const (
	codeNone   codeKind = iota // runs no program we can name (--version, -m module, a syntax check)
	codeInline                 // code is in the argv
	codeStdin                  // the program is standard input
	codeScript                 // the program is a file (or a URL, for deno)
)

// codeCall is one interpreter invocation.
type codeCall struct {
	lang  string // canonical language
	kind  codeKind
	code  Word   // codeInline: the program text
	file  Word   // codeScript: the script operand
	args  []Word // the program's own arguments
	chdir *Word  // the folder the interpreter moves to first (ruby -C, bun --cwd)
}

// codeGrammar is the option grammar of one interpreter. The word lists are
// space separated.
type codeGrammar struct {
	lang string
	// Short option letters. code: the value is program text; optCode: program
	// text when the next word is not an option (node -p); value: the value is
	// attached or the next word; rest: the value is the rest of the word only;
	// digits: the letter takes digits and the cluster goes on (perl -0777ne);
	// none: no program runs.
	code, optCode, script, value, rest, digits, none string
	chdir                                            string // a value letter that names the working folder
	// Long options, as above.
	longCode, longOptCode, longScript, longValue, longNone, longChdir string
	// codeGoesOn: options go on after program text, and several texts are
	// joined with newlines (perl and ruby -e A -e B).
	codeGoesOn bool
	// firstIsCode: the first operand is program text (deno eval CODE, awk PROG).
	firstIsCode bool
	// noStdin: no operand does not read program text from standard input (awk).
	noStdin bool
}

const nodeLongValues = "--require --import --loader --experimental-loader --conditions --input-type --env-file --env-file-if-exists --title --inspect-port --icu-data-dir --openssl-config --redirect-warnings --diagnostic-dir --watch-path --test-name-pattern --test-reporter --test-reporter-destination --unhandled-rejections --dns-result-order --secure-heap --experimental-default-type --disable-warning --tsconfig"

func codeGrammarFor(family string) (codeGrammar, bool) {
	switch family {
	case "python":
		return codeGrammar{lang: "python", code: "c", value: "WXQ", none: "mhV",
			longValue: "--check-hash-based-pycs", longNone: "--help --help-env --help-xoptions --help-all --version"}, true
	case "node":
		return codeGrammar{lang: "javascript", code: "e", optCode: "p", value: "rC", none: "chv",
			longCode: "--eval", longOptCode: "--print", longValue: nodeLongValues,
			longNone: "--check --help --version --v8-options --run --completion-bash"}, true
	case "tsx":
		return codeGrammar{lang: "typescript", code: "e", optCode: "p", value: "rC", none: "chv",
			longCode: "--eval", longOptCode: "--print", longValue: nodeLongValues,
			longNone: "--check --help --version"}, true
	case "ts-node":
		return codeGrammar{lang: "typescript", code: "e", optCode: "p", value: "rPOCDI", none: "hv",
			longCode: "--eval", longOptCode: "--print",
			longValue: "--require --project --compilerOptions --compiler-options --compiler --ignore --ignoreDiagnostics --ignore-diagnostics --cwd --scope-dir --scopeDir",
			longNone:  "--help --version --showConfig --show-config --init"}, true
	case "deno":
		return codeGrammar{lang: "typescript", value: "cL", none: "hV",
			longValue: "--config --import-map --ext --cert --location --seed --log-level --preload --conditions",
			longNone:  "--help --version"}, true
	case "bun":
		return codeGrammar{lang: "typescript", code: "e", optCode: "p", value: "rcdl", none: "hv",
			longCode: "--eval", longOptCode: "--print",
			longValue: "--preload --require --import --config --define --loader --conditions --tsconfig-override --env-file --port --filter --shell --install --main-fields --extension-order",
			longNone:  "--help --version --revision", longChdir: "--cwd"}, true
	case "ruby":
		return codeGrammar{lang: "ruby", code: "e", value: "IrEC", rest: "FiKTWx", digits: "0", none: "ch", chdir: "C", codeGoesOn: true,
			longValue: "--encoding --external-encoding --internal-encoding",
			longNone:  "--help --version --copyright"}, true
	case "perl":
		return codeGrammar{lang: "perl", code: "eE", value: "IMm", rest: "FiCDxV", digits: "0l", none: "chv", codeGoesOn: true,
			longNone: "--help --version"}, true
	case "php":
		return codeGrammar{lang: "php", code: "r", script: "f", value: "dcStz", none: "lvhimswa",
			longCode: "--run", longScript: "--file",
			longValue: "--define --php-ini --zend-extension",
			longNone:  "--help --version --info --modules --syntax-check --syntax-highlight --strip --interactive"}, true
	case "lua":
		return codeGrammar{lang: "lua", code: "e", value: "lj", rest: "O", none: "vhb", codeGoesOn: true,
			longNone: "--help --version"}, true
	case "rscript":
		return codeGrammar{lang: "r", code: "e", none: "h", codeGoesOn: true,
			longScript: "--file", longNone: "--help --version"}, true
	case "awk":
		return codeGrammar{lang: "awk", code: "e", script: "fE", value: "FvWil", none: "Vh",
			codeGoesOn: true, firstIsCode: true, noStdin: true,
			longCode: "--source", longScript: "--file --exec",
			longValue: "--assign --field-separator --include --load",
			longNone:  "--help --version"}, true
	}
	return codeGrammar{}, false
}

// codeFamily is the interpreter a program name runs, without its version
// (python3.12, perl5.36.0, ruby3.2); "" when it is none of them.
func codeFamily(program string) string {
	program = strings.TrimSuffix(strings.ToLower(program), ".exe")
	switch program {
	case "tsx", "ts-node", "deno", "bun":
		return program
	case "ts-node-esm", "ts-node-script", "ts-node-transpile-only", "ts-node-cwd":
		return "ts-node"
	case "rscript":
		return "rscript"
	case "awk", "gawk", "mawk", "nawk":
		return "awk"
	}
	switch base := strings.TrimRight(program, "0123456789."); base {
	case "python", "pythonw", "pypy", "ipython", "py":
		return "python"
	case "node", "nodejs":
		return "node"
	case "ruby", "jruby", "truffleruby":
		return "ruby"
	case "perl":
		return "perl"
	case "pwsh", "powershell", "pwsh-preview":
		return "powershell"
	case "php":
		return "php"
	case "lua", "luajit":
		return "lua"
	}
	return ""
}

// codeCallFor reads an interpreter's arguments; ok is false when program is not
// one of the interpreters (PowerShell hosts are read by powerShellCall).
func codeCallFor(program string, args []Word) (codeCall, bool) {
	family := codeFamily(program)
	g, ok := codeGrammarFor(family)
	if !ok {
		return codeCall{}, false
	}
	if family == "python" && strings.HasPrefix(strings.ToLower(program), "py") && !strings.HasPrefix(strings.ToLower(program), "pyt") {
		// The Windows launcher: py -3.12 -c CODE.
		for len(args) > 0 && args[0].Static && isPyLauncherVersion(args[0].Value) {
			args = args[1:]
		}
	}
	cc := g.read(args)
	switch family {
	case "deno", "bun", "tsx":
		cc = runtimeSubcommand(family, g, cc)
	}
	if cc.kind == codeScript && cc.file.Static {
		cc.lang = scriptLanguage(cc.lang, cc.file.Value)
	}
	return cc, true
}

func isPyLauncherVersion(v string) bool {
	return len(v) > 1 && v[0] == '-' && v[1] >= '0' && v[1] <= '9'
}

// runtimeSubcommand reads the command word of deno, bun and tsx, which the
// option scan took for the script.
func runtimeSubcommand(family string, g codeGrammar, cc codeCall) codeCall {
	if cc.kind != codeScript || !cc.file.Static {
		if family == "deno" && cc.kind == codeStdin {
			cc.kind = codeNone // deno with no operand is the interactive prompt
		}
		return cc
	}
	sub := cc.file.Value
	again := func(g codeGrammar) codeCall {
		next := g.read(cc.args)
		if next.chdir == nil {
			next.chdir = cc.chdir
		}
		return next
	}
	switch {
	case family == "tsx" && sub == "watch":
		return again(g)
	case family == "bun" && sub == "run":
		cc = again(g)
	case family == "deno":
		switch sub {
		case "eval":
			g.firstIsCode = true
			g.none = "h"
			return again(g)
		case "repl":
			g.longCode = "--eval"
			if next := again(g); next.kind == codeInline {
				return next
			}
			return codeCall{lang: cc.lang}
		case "run", "serve", "test", "bench":
			next := again(g)
			if next.kind == codeStdin {
				next.kind = codeNone // no operand: deno reads the project, not stdin
			}
			return next
		}
	}
	// bun NAME and bun run NAME are package scripts unless NAME is a file.
	if cc.kind == codeScript && cc.file.Static && !looksScriptFile(cc.file.Value) {
		return codeCall{lang: cc.lang}
	}
	return cc
}

func looksScriptFile(v string) bool {
	return strings.ContainsAny(v, `/\.`)
}

// scriptLanguage is the language a script file is read as: its extension when
// the interpreter honors it, else the interpreter's own.
func scriptLanguage(lang, file string) string {
	if lang != "javascript" && lang != "typescript" {
		return lang
	}
	if l := extensionLanguage(file); l == "javascript" || l == "typescript" || l == "tsx" {
		return l
	}
	return lang
}

// extensionLanguage names the language of a file by its extension, "" for any
// other.
func extensionLanguage(file string) string {
	file = strings.ToLower(file)
	dot := strings.LastIndexByte(file, '.')
	if dot < 0 || strings.ContainsAny(file[dot:], `/\`) {
		return ""
	}
	switch file[dot:] {
	case ".py", ".pyw":
		return "python"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".mts", ".cts":
		return "typescript"
	case ".tsx":
		return "tsx"
	case ".rb":
		return "ruby"
	case ".pl", ".pm":
		return "perl"
	case ".ps1", ".psm1":
		return "powershell"
	case ".php":
		return "php"
	case ".lua":
		return "lua"
	case ".r":
		return "r"
	case ".awk":
		return "awk"
	}
	return ""
}

// listHas reports a word of a space separated list.
func listHas(list, word string) bool {
	for list != "" {
		var w string
		w, list, _ = strings.Cut(list, " ")
		if w == word {
			return true
		}
	}
	return false
}

func literalWord(v string) Word { return Word{Value: v, Static: true, Quoted: true} }

// read scans the options up to the program.
func (g codeGrammar) read(args []Word) codeCall {
	cc := codeCall{lang: g.lang}
	var codes []Word
	var scriptFile Word
	hasScript := false
	finish := func(rest []Word) codeCall {
		cc.kind, cc.code, cc.args = codeInline, joinCode(codes), rest
		if g.lang == "javascript" {
			for _, a := range args {
				if a.Static && strings.HasPrefix(a.Value, "--input-type=") && strings.HasSuffix(a.Value, "-typescript") {
					cc.lang = "typescript"
				}
			}
		}
		return cc
	}
	// Python's -c terminates option parsing, so a following "--" stays in
	// sys.argv; Node-family interpreters strip one leading "--" before script
	// arguments.
	inlineArgs := func(rest []Word) []Word {
		if g.lang == "python" {
			return rest
		}
		return dropDashes(rest)
	}
	i := 0
scan:
	for i < len(args) {
		a := args[i]
		// A dynamic word may be an option or the program: the scan ends and
		// the word stands as a program nobody can name.
		if !a.Static || a.Value == "-" || !strings.HasPrefix(a.Value, "-") {
			break
		}
		v := a.Value
		i++
		if v == "--" {
			break
		}
		if strings.HasPrefix(v, "--") {
			name, inline, has := strings.Cut(v, "=")
			switch {
			case listHas(g.longNone, name):
				return cc
			case listHas(g.longCode, name), listHas(g.longOptCode, name):
				switch {
				case has:
					codes = append(codes, literalWord(inline))
				case listHas(g.longOptCode, name) && !nextIsCode(args, i):
					continue
				case i < len(args):
					codes = append(codes, args[i])
					i++
				default:
					return cc
				}
				if !g.codeGoesOn {
					return finish(inlineArgs(args[i:]))
				}
			case listHas(g.longScript, name):
				var val Word
				if has {
					val = literalWord(inline)
				} else if i < len(args) {
					val = args[i]
					i++
				} else {
					return cc
				}
				if !hasScript {
					hasScript, scriptFile = true, val
				}
			case name == g.longChdir && g.longChdir != "":
				if has {
					wd := literalWord(inline)
					cc.chdir = &wd
				} else if i < len(args) {
					cc.chdir = &args[i]
					i++
				} else {
					return cc
				}
			case !has && listHas(g.longValue, name):
				if i >= len(args) {
					return cc
				}
				i++
			}
			continue
		}
		for j := 1; j < len(v); j++ {
			ch := v[j]
			rest := v[j+1:]
			switch {
			case strings.IndexByte(g.none, ch) >= 0:
				return cc
			case strings.IndexByte(g.code, ch) >= 0, strings.IndexByte(g.optCode, ch) >= 0:
				optional := strings.IndexByte(g.optCode, ch) >= 0
				switch {
				case optional && rest != "":
					continue // node -pe CODE: a switch of the cluster
				case optional && !nextIsCode(args, i):
					continue scan
				case rest != "":
					codes = append(codes, literalWord(rest))
				case i < len(args):
					codes = append(codes, args[i])
					i++
				default:
					return cc
				}
				if !g.codeGoesOn {
					return finish(inlineArgs(args[i:]))
				}
				continue scan
			case strings.IndexByte(g.script, ch) >= 0:
				var val Word
				if rest != "" {
					val = literalWord(rest)
				} else if i < len(args) {
					val = args[i]
					i++
				} else {
					return cc
				}
				if !hasScript {
					hasScript, scriptFile = true, val
				}
				continue scan
			case strings.IndexByte(g.value, ch) >= 0:
				var val Word
				if rest != "" {
					val = literalWord(rest)
				} else if i < len(args) {
					val = args[i]
					i++
				} else {
					return cc
				}
				if g.chdir != "" && ch == g.chdir[0] {
					cc.chdir = &val
				}
				continue scan
			case strings.IndexByte(g.rest, ch) >= 0:
				continue scan
			case strings.IndexByte(g.digits, ch) >= 0:
				for j+1 < len(v) && (v[j+1] >= '0' && v[j+1] <= '9') {
					j++
				}
			}
		}
	}
	rest := args[i:]
	switch {
	case len(codes) > 0:
		return finish(rest)
	case hasScript:
		if scriptFile.Static && scriptFile.Value == "-" {
			cc.kind, cc.args = codeStdin, rest
		} else {
			cc.kind, cc.file, cc.args = codeScript, scriptFile, rest
		}
	case len(rest) == 0:
		if !g.noStdin {
			cc.kind = codeStdin
		}
	case !g.noStdin && rest[0].Static && rest[0].Value == "-":
		cc.kind, cc.args = codeStdin, rest[1:]
	case g.firstIsCode:
		cc.kind, cc.code, cc.args = codeInline, rest[0], rest[1:]
	default:
		cc.kind, cc.file, cc.args = codeScript, rest[0], rest[1:]
	}
	return cc
}

// nextIsCode reports that the word at i can be the program text of an option
// whose value is optional.
func nextIsCode(args []Word, i int) bool {
	return i < len(args) && (!args[i].Static || !strings.HasPrefix(args[i].Value, "-"))
}

func dropDashes(args []Word) []Word {
	if len(args) > 0 && args[0].Static && args[0].Value == "--" {
		return args[1:]
	}
	return args
}

// joinCode is the program several -e options make.
func joinCode(codes []Word) Word {
	if len(codes) == 1 {
		return codes[0]
	}
	parts := make([]string, len(codes))
	for i, c := range codes {
		if !c.Static {
			return Word{Reason: ReasonDynamicExpansion}
		}
		parts[i] = c.Value
	}
	return literalWord(strings.Join(parts, "\n"))
}

// interpCall is the same invocation as the inline-code reader takes it.
func (cc codeCall) interpCall() interpCall {
	switch cc.kind {
	case codeInline:
		return interpCall{inline: true, code: cc.code, args: cc.args}
	case codeStdin:
		return interpCall{stdin: true, args: cc.args}
	}
	return interpCall{scriptSeen: true}
}

// powerShellCall reads the arguments of a powershell or pwsh host for the
// forms the walker does not lower itself: a script file (-File, or the
// positional file of pwsh), a program on standard input, and command text that
// carries a double quote. Any other command text is lowered as a nested script,
// where unwrapCodeScopedInput reads it.
func powerShellCall(host string, args []Word) codeCall {
	cc := codeCall{lang: "powershell"}
	for i := 0; i < len(args); i++ {
		if !args[i].Static {
			return cc
		}
		v := args[i].Value
		if v == "-" {
			cc.kind, cc.args = codeStdin, args[i+1:]
			return cc
		}
		if !strings.HasPrefix(v, "-") {
			if strings.HasSuffix(strings.ToLower(v), ".ps1") {
				cc.kind, cc.file, cc.args = codeScript, args[i], args[i+1:]
				return cc
			}
			break
		}
		name := strings.ToLower(strings.TrimLeft(v, "-"))
		if name != "" && strings.HasPrefix("file", name) {
			if i+1 < len(args) {
				cc.kind, cc.file, cc.args = codeScript, args[i+1], args[i+2:]
				if args[i+1].Static && args[i+1].Value == "-" {
					cc.kind = codeStdin
				}
			}
			return cc
		}
		if psHostSwitches[name] {
			continue
		}
		if psHostValued[name] {
			i++
			continue
		}
		break
	}
	code, ok, opaque := powershellLaunchCode(host, args)
	switch {
	case opaque:
	case !ok, strings.TrimSpace(code) == "-":
		cc.kind = codeStdin
	case strings.Contains(code, `"`):
		cc.kind, cc.code = codeInline, literalWord(code)
	}
	return cc
}

// shebangLanguage is the language the first line of a script names; known is
// false when the text has no interpreter line.
func shebangLanguage(text string) (lang string, known bool) {
	if !strings.HasPrefix(text, "#!") {
		return "", false
	}
	line, _, _ := strings.Cut(text[2:], "\n")
	for _, f := range strings.Fields(line) {
		base := programBasename(f, FlavorPOSIX)
		if base == "env" || strings.HasPrefix(f, "-") || strings.Contains(f, "=") {
			continue
		}
		family := codeFamily(base)
		if family == "powershell" {
			return family, true
		}
		g, _ := codeGrammarFor(family)
		return g.lang, true
	}
	return "", true
}
