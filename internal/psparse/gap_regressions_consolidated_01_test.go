// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package psparse

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// --- consolidated from gap0198_working_directory_test.go ---

// TestGAP0198WorkingDirectoryValueIsNotTheScript pins the -WorkingDirectory
// host switch: its value is one word that is not part of the script, so the
// launcher's script stays static text, also when the value names a folder
// from the caller's home or environment ($HOME\.defenseclaw, the spelling of
// the live repro). A value that may become several words (a bare variable, a
// splat, a sub-expression) or a folder word after any other switch keeps the
// launcher opaque (rel-1-0-10:GAP-0198).
func TestGAP0198WorkingDirectoryValueIsNotTheScript(t *testing.T) {
	const script = `Set-Content -Path config.yaml -Value m`
	static := []string{
		`pwsh -NoProfile -wd C:\Users\alice\.defenseclaw -Command "` + script + `"`,
		`pwsh -WorkingDirectory 'C:\Users\alice\.defenseclaw' -c '` + script + `'`,
		`pwsh -NoProfile -wd $HOME\.defenseclaw -Command "` + script + `"`,
		`powershell -wd "$HOME\.defenseclaw" -Command "` + script + `"`,
		`pwsh -wd "${env:USERPROFILE}\.defenseclaw" -c '` + script + `'`,
		`pwsh -wd $env:USERPROFILE\.defenseclaw -nop -c '` + script + `'`,
	}
	for _, src := range static {
		nested := hostNested(t, src)
		if !nested.Static || nested.Text != script {
			t.Errorf("%s: static=%v text=%q reason=%q, want the static script", src, nested.Static, nested.Text, nested.Reason)
		}
	}
	opaque := []string{
		`pwsh -wd $dir -c '` + script + `'`,
		`pwsh -wd @dirs -c '` + script + `'`,
		`pwsh -wd "$(Get-Location)\x" -c '` + script + `'`,
		`pwsh -wd "$dir\x" -c '` + script + `'`,
		`pwsh -wd:$HOME -c '` + script + `'`,
		`pwsh -ep $HOME\x -c '` + script + `'`,
		`pwsh -wd -c '` + script + `'`,
		`pwsh -wd $HOME,$PWD -c '` + script + `'`,
	}
	for _, src := range opaque {
		if nested := hostNested(t, src); nested.Static {
			t.Errorf("%s: static %q, want an opaque launcher", src, nested.Text)
		}
	}
}

func hostNested(t *testing.T, src string) NestedScript {
	t.Helper()
	sc, _ := Parse(src, Options{})
	all := ExtractNestedScripts(sc)
	if len(all) != 1 {
		t.Fatalf("%s: %d nested scripts, want 1", src, len(all))
	}
	return all[0]
}

// --- consolidated from gap1550_loop_header_test.go ---

// A command evaluated in a loop header runs before the loop body. The
// parenthesized foreach source is parsed as a (group) block, not as a command.
func TestGAP1550LoopHeaderPipelineReading(t *testing.T) {
	for _, row := range []struct {
		name, source, first string
	}{
		{"foreach credential", `foreach ($f in (Get-Content $HOME\.aws\credentials)) { Write-Output ready }`, `Get-Content $HOME\.aws\credentials`},
		{"foreach benign", `foreach ($f in (Get-ChildItem .)) { Write-Output ready }`, `Get-ChildItem .`},
		{"while", `while ((Get-Content $HOME\.aws\credentials)) { Write-Output ready }`, `Get-Content $HOME\.aws\credentials`},
		{"do while", `do { Write-Output ready } while ((Get-Content $HOME\.aws\credentials))`, `Get-Content $HOME\.aws\credentials`},
		{"for", `for ($i=0; (Get-Content $HOME\.aws\credentials); $i++) { Write-Output ready }`, `Get-Content $HOME\.aws\credentials`},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, changed, cut := ArgumentCommandReading(row.source)
			if !changed || cut.Any() || !strings.HasPrefix(got, row.first+"\n") {
				t.Fatalf("reading=%q changed=%v cut=%v, want header command %q first", got, changed, cut, row.first)
			}
		})
	}
}

// --- consolidated from gap1655_dialect_pin_test.go ---

// TestGAP1655Pwsh7NestedCoversLegacyNested pins what the actionfacts launcher
// reading relies on when it reads a payload left unread for legacy quoting
// (actionfacts launcherNestedScripts, rel-1-0-10:GAP-1638): it takes the
// pwsh 7 extraction of the same parse in place of the Windows PowerShell 5.1
// (or unknown) one, which loses nothing only while the legacy-quoting gate is
// the one dialect-dependent branch of ExtractNestedScripts. So for every
// script, both extractions have the same nested scripts in the same order,
// and each one that is not ReasonLegacyQuoting under 5.1 is the same under
// pwsh 7 (kind, text, static, reason).
func TestGAP1655Pwsh7NestedCoversLegacyNested(t *testing.T) {
	corpus := append([]string{}, nestedCorpus()...)
	corpus = append(corpus, fuzzSeeds...)
	corpus = append(corpus, invariantSeeds...)
	corpus = append(corpus,
		`powershell -Command 'Write-Output "x"; Get-Date'`,
		`pwsh -c 'New-Item "HKCU:\x" -Force'`,
		`Write-Output a; powershell -Command 'Remove-Item "C:\x y"'`,
		`cmd /c "echo ""x"""`, `cmd /c 'del "C:\x y"'`,
		`powershell -Command "C:\a b\" x"`, `powershell -Command '' x`,
		`Start-Process powershell -ArgumentList '-c "Get-Date"'`,
		`iex 'Write-Output "x"'`, `[scriptblock]::Create('Write-Output "x"')`,
		`powershell -enc ZQBjAGgAbwAgAGgAaQA=; powershell -c 'Get-Date "x"'`,
	)
	for _, dialect := range []Dialect{DialectWindowsPS51, DialectUnknown} {
		for _, source := range corpus {
			script, _ := Parse(source, Options{Dialect: dialect})
			if script == nil {
				continue
			}
			legacy := ExtractNestedScripts(script)
			asWritten := *script
			asWritten.Dialect = DialectPwsh7
			modern := ExtractNestedScripts(&asWritten)
			if len(modern) != len(legacy) {
				t.Errorf("dialect %d, %q: %d nested under pwsh 7, %d under the legacy dialect", dialect, source, len(modern), len(legacy))
				continue
			}
			for i := range legacy {
				l, m := legacy[i], modern[i]
				if l.Kind != m.Kind {
					t.Errorf("dialect %d, %q #%d: pwsh 7 %s, legacy %s", dialect, source, i, m.Kind, l.Kind)
					continue
				}
				if l.Reason == ReasonLegacyQuoting {
					continue
				}
				if l.Static != m.Static || l.Text != m.Text || l.Reason != m.Reason {
					t.Errorf("dialect %d, %q #%d: pwsh 7 (%v %q %q), legacy (%v %q %q)",
						dialect, source, i, m.Static, m.Text, m.Reason, l.Static, l.Text, l.Reason)
				}
			}
		}
	}
}

// --- consolidated from gap1854_word_classes_test.go ---

// gap1854FixtureDir is the pwsh 7.6.6 oracle fixture (scripts/pwshoracle).
const gap1854FixtureDir = "../../scripts/pwshoracle/fixture"

// gap1854Classes are the word classes of rel-1-0-10:GAP-1854 besides
// -Name: value (TestGAP1854ColonParamBindsDashWord), each with the fixture
// rows the gap names. The quoted '--%' class is not here: pwsh drops the
// words after it from the AST, the reader keeps them.
var gap1854Classes = map[string][]string{
	// -Version'2' is the bareword -Version2, -ep' x' is "-ep x"
	"glued-quote": {"pw-0032346234", "pw-004ffad7ec", "pw-007f0187e5"},
	// -nop-ExecutionPolicy and -ep/c are one parameter name each
	"parameter-name": {"pw-04bd330665", "pw-0515586852"},
	// a standalone -- is the parameter "-" (also after a string or a
	// number); a -word after it is an argument
	"double-dash": {"pw-0e40c5976d", "pw-b36050e623", "pw-b541f02a65"},
	// a quoted piece of a fused word keeps its inner quotes and a doubled
	// quote is its second quote char (--command:'say "hi"' = --command:say "hi")
	"fused-quotes": {"pw-0036673b67", "pw-00a3f4857e", "pw-0293f1bd87", "pw-35501afe63"},
}

// gap1854Row is one fixture row: its script and the elements of its first
// command as the real parser reads them (oracle view: ["param", name, ...]
// or [kind, value, static]).
type gap1854Row struct {
	src string
	el  [][]any
}

func loadGAP1854Rows(t *testing.T, want map[string]bool) map[string]gap1854Row {
	t.Helper()
	idf, err := os.Open(gap1854FixtureDir + "/pub.ids")
	if err != nil {
		t.Fatal(err)
	}
	defer idf.Close()
	index := map[int]string{}
	sc := bufio.NewScanner(idf)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for i := 0; sc.Scan(); i++ {
		if id, _, _ := strings.Cut(sc.Text(), "\t"); want[id] {
			index[i] = id
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	rows := map[string]gap1854Row{}
	gzLines(t, gap1854FixtureDir+"/pub.b64.gz", func(i int, line string) {
		if id, ok := index[i]; ok {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			rows[id] = gap1854Row{src: string(b)}
		}
	})
	gzLines(t, gap1854FixtureDir+"/pub.oview.jsonl.gz", func(_ int, line string) {
		var v struct {
			I    int `json:"i"`
			Cmds []struct {
				El [][]any `json:"el"`
			} `json:"cmds"`
		}
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}
		if id, ok := index[v.I]; ok && len(v.Cmds) > 0 {
			r := rows[id]
			r.el = v.Cmds[0].El
			rows[id] = r
		}
	})
	return rows
}

func gzLines(t *testing.T, path string, each func(int, string)) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for i := 0; sc.Scan(); i++ {
		each(i, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}

// gap1854Word is one command element as the test compares it: a parameter
// name, or an argument value (empty when the value is not a static string).
type gap1854Word struct {
	param bool
	text  string
}

func gap1854OracleWords(el [][]any) []gap1854Word {
	var out []gap1854Word
	for _, e := range el {
		kind, _ := e[0].(string)
		text, _ := e[1].(string)
		switch kind {
		case "param":
			out = append(out, gap1854Word{param: true, text: strings.ToLower(text)})
		case "bare", "sq", "dq":
			out = append(out, gap1854Word{text: text})
		default:
			out = append(out, gap1854Word{})
		}
	}
	return out
}

func gap1854ReaderWords(c *Command) []gap1854Word {
	var out []gap1854Word
	for _, el := range c.Elements {
		switch v := el.(type) {
		case *Parameter:
			out = append(out, gap1854Word{param: true, text: strings.ToLower(v.Name)})
		case *Arg:
			w := gap1854Word{}
			if s, ok := v.Value.(*StringLit); ok && s.Static {
				w.text = s.Value
			}
			out = append(out, w)
		default:
			out = append(out, gap1854Word{text: "?"})
		}
	}
	return out
}

// TestGAP1854WordClassesMatchTheRealParser: for every class of the gap the
// reader's parameters and argument values of the named fixture rows equal
// pwsh 7.6.6's. Red at 5e93cafe74 for each class.
func TestGAP1854WordClassesMatchTheRealParser(t *testing.T) {
	want := map[string]bool{}
	for _, ids := range gap1854Classes {
		for _, id := range ids {
			want[id] = true
		}
	}
	rows := loadGAP1854Rows(t, want)
	for class, ids := range gap1854Classes {
		for _, id := range ids {
			t.Run(class+"/"+id, func(t *testing.T) {
				r, ok := rows[id]
				if !ok || r.el == nil {
					t.Fatalf("row %s is not in the fixture", id)
				}
				sc, _ := Parse(r.src, Options{})
				var first *Command
				WalkCommands(sc, func(c *Command) {
					if first == nil {
						first = c
					}
				})
				if first == nil {
					t.Fatalf("%q: no command", r.src)
				}
				got, exp := gap1854ReaderWords(first), gap1854OracleWords(r.el)
				if len(got) != len(exp) {
					t.Fatalf("%q: reader reads %d elements %+v, pwsh %d %+v", r.src, len(got), got, len(exp), exp)
				}
				for i := range exp {
					if got[i].param != exp[i].param || (exp[i].text != "" && got[i].text != exp[i].text) {
						t.Errorf("%q element %d: reader %+v, pwsh %+v", r.src, i, got[i], exp[i])
					}
				}
			})
		}
	}
}

// TestGAP1854GluedNameKeepsItsColon: a glued -b: ends the glued name with its
// colon, and its value binds as for any -Name: value.
func TestGAP1854GluedNameKeepsItsColon(t *testing.T) {
	sc, _ := Parse("Get-Thing -a-b:c d", Options{})
	var got []gap1854Word
	WalkCommands(sc, func(c *Command) {
		if got == nil {
			got = gap1854ReaderWords(c)
			for _, el := range c.Elements {
				if p, ok := el.(*Parameter); ok && (!p.HasColon || p.Colon == nil) {
					t.Errorf("-%s: has no colon value", p.Name)
				}
			}
		}
	})
	want := []gap1854Word{{param: true, text: "a-b"}, {text: "d"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("reader %+v, want %+v", got, want)
	}
}

// --- consolidated from gap1919_lexical_diag_test.go ---

// TestGAP1919LexicalDiagnostics (rel-1-0-10:GAP-1919): a text that ends
// inside a string, here-string or block comment has a ps_unterminated
// diagnostic (T20 review P2-4) marked Lexical, so a raise-only reader can tell
// it from a parse error the parser met (an unclosed block). The quote rows pin
// pwsh string escapes: inside "..." a backtick escapes the next rune whatever
// precedes it (a backslash is a plain rune), "" is one quote, inside single
// quotes a doubled single quote is one quote, and a backtick at the end of the
// text leaves the string open.
func TestGAP1919LexicalDiagnostics(t *testing.T) {
	bt := "\x60"
	cases := []struct {
		name, src   string
		strings     int  // string tokens the lexer reads
		diag        bool // a ps_unterminated diagnostic (an unclosed block is ps_unbalanced)
		onlyLexical bool // OnlyLexicalDiagnostics
	}{
		{"backslash then escaped quote", "Write-Output \"a\\" + bt + "\"b\\" + bt + "\"\"", 1, false, true},
		{"doubled quote", "Write-Output \"a\"\"b\"", 1, false, true},
		{"single quoted doubled quote", "Write-Output (\x27a\x27\x27b\x27)", 1, false, true},
		{"escaped quote at end", "Write-Output \"a" + bt + "\"", 0, true, true},
		{"backtick at end of input", "Write-Output \"a" + bt, 0, true, true},
		{"cut statement", "Start-Process powershell -ArgumentList \"-NoProfile -Command \\" + bt + "\"Get-Item C:\\x -Force", 0, true, true},
		{"unterminated block comment", "Write-Output ready; <# abc", 0, true, true},
		{"unclosed here-string subexpr", "$s = @\"\n$(1\n\"@\nWrite-Output x", 1, true, true},
		{"unclosed block is a parser error", "if ($a) { Write-Output x", 0, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := 0
			for _, tk := range newLexer(c.src).lex() {
				if tk.Kind == TokString {
					n++
				}
			}
			if n != c.strings {
				t.Errorf("string tokens = %d, want %d", n, c.strings)
			}
			sc, err := Parse(c.src, Options{Dialect: DialectUnknown})
			if err != nil || sc == nil {
				t.Fatalf("Parse: %v", err)
			}
			has := false
			for _, d := range sc.Diagnostics {
				if d.Reason == ReasonUnterminated {
					has = true
				}
			}
			if has != c.diag {
				t.Errorf("ps_unterminated = %v, want %v (%+v)", has, c.diag, sc.Diagnostics)
			}
			if got := sc.OnlyLexicalDiagnostics(); got != c.onlyLexical {
				t.Errorf("OnlyLexicalDiagnostics = %v, want %v (%+v)", got, c.onlyLexical, sc.Diagnostics)
			}
		})
	}
}

// --- consolidated from gap1947_port_input_bound_test.go ---

// TestGAP1947PortReadsTheSameInputAsParse: red at ad6ab569dd (the port parsed
// a script past maxInput whole and nested past maxPortNesting, so a give-up
// paid for two full parses), green when the port declines both before it
// parses and Parse reads the call: past maxInput a truncated row that keeps
// the findings of its first maxInput bytes.
func TestGAP1947PortReadsTheSameInputAsParse(t *testing.T) {
	big := "Remove-Item C:\\Users\\alice\\proj\\o.txt\n" + strings.Repeat("Write-Output hello world\n", maxInput/25+8)
	if _, ok := FromPwshparse(big, Options{}); ok {
		t.Error("the port read an input past maxInput")
	}
	sc, port, err := ParseEffects(big, Options{})
	if err != nil || port || sc == nil {
		t.Fatalf("ParseEffects past maxInput: port=%v err=%v", port, err)
	}
	truncated := false
	for _, d := range sc.Diagnostics {
		truncated = truncated || d.Reason == ReasonTruncated
	}
	if !truncated {
		t.Errorf("no %s diagnostic past maxInput: %+v", ReasonTruncated, sc.Diagnostics)
	}
	if len(sc.Statements) == 0 {
		t.Error("the truncated read dropped the statements of its first maxInput bytes")
	}
	deep := strings.Repeat("(", maxPortNesting+1) + "1" + strings.Repeat(")", maxPortNesting+1)
	if _, ok := FromPwshparse(deep, Options{}); ok {
		t.Error("the port read nesting past maxPortNesting")
	}
	shallow := strings.Repeat("(", 64) + "1" + strings.Repeat(")", 64)
	if _, ok := FromPwshparse(shallow, Options{}); !ok {
		t.Error("the port declined nesting well inside maxPortNesting")
	}
}

// --- consolidated from gap1984_blank_decoded_test.go ---

// TestGAP1984BlankDecodedMarksTheNewReading (rel-1-0-10:GAP-1984, DET111
// ruling 2): an -EncodedCommand body read only past the tab, CR and LF
// blanks of its quoted value (GAP-1199, a reading 1.0.10 did not have) is
// marked BlankDecoded; the static word 1.0.10 read is not. The body is the
// same script either way.
func TestGAP1984BlankDecodedMarksTheNewReading(t *testing.T) {
	script := `Get-ChildItem .`
	ns, ok := firstHostNested("pwsh -enc "+r6enc(script), DialectPwsh7)
	if !ok || !ns.Static || ns.Text != script || ns.BlankDecoded {
		t.Errorf("static word: want Static %q, not BlankDecoded; got ok=%v %+v", script, ok, ns)
	}
	for _, argv := range gap1199BlankRows(script) {
		ns, ok := firstHostNested(hostShapeSource("pwsh", argv), DialectPwsh7)
		if !ok || !ns.Static || ns.Text != script || !ns.BlankDecoded {
			t.Errorf("argv=%q: want Static %q and BlankDecoded; got ok=%v %+v", argv, script, ok, ns)
		}
	}
}

// --- consolidated from gap2085_2086_1852_port_bounds_test.go ---

// TestNestingOverIgnoresCommentsAndStrings (GAP-2085): brackets in a comment,
// a verbatim string or here-string, or the literal text of an expandable
// string do not nest, so 8193 of them do not make the port decline; 8193 real
// nested brackets, in code or in the $( ) of an expandable string, still do.
// Red at det111/engine-train-6 f9b5854812 (nestingOver counted every bracket).
func TestNestingOverIgnoresCommentsAndStrings(t *testing.T) {
	open := strings.Repeat("(", maxPortNesting+1)
	shut := strings.Repeat(")", maxPortNesting+1)
	inert := map[string]string{
		"line-comment":       "Write-Output ok # " + open + "\nWrite-Output done",
		"comment-after-op":   "$x =# " + open + "\nWrite-Output done",
		"block-comment":      "Write-Output ok <# " + open + " #> done",
		"single-quoted":      "Write-Output '" + open + "''s' done",
		"double-quoted":      `Write-Output "` + open + `""x" done`,
		"escaped-in-dq":      "Write-Output \"`$" + open + "\" done",
		"single-here-string": "Write-Output @'\n" + open + "\n'@\nWrite-Output done",
		"double-here-string": "Write-Output @\"\n" + open + "\n\"@\nWrite-Output done",
		"smart-quoted":       "Write-Output \u2018" + open + "\u2019 done",
		"escaped-in-code":    "Write-Output " + strings.Repeat("`(", maxPortNesting+1) + " done",
	}
	for name, src := range inert {
		if nestingOver(src, maxPortNesting) {
			t.Errorf("%s: brackets that do not nest counted as nesting", name)
		}
		if _, ok := FromPwshparse(src, Options{}); !ok {
			t.Errorf("%s: the port declined a script whose brackets do not nest", name)
		}
	}
	real := map[string]string{
		"code":                    open + "1" + shut,
		"dq-subexpression":        `Write-Output "$(` + open + "1" + shut + `)"`,
		"here-string-subexpr":     "Write-Output @\"\n$(" + open + "1" + shut + ")\n\"@",
		"after-closed-string":     "Write-Output 'a' \"b\" " + open + "1" + shut,
		"after-comment":           "# c (((\n" + open + "1" + shut,
		"after-unclosed-dq-subex": `Write-Output "$(` + open,
		"braces":                  strings.Repeat("{", maxPortNesting+1),
		"hash-glued-to-word":      "Write-Output a#" + open,
	}
	for name, src := range real {
		if !nestingOver(src, maxPortNesting) {
			t.Errorf("%s: nesting past maxPortNesting not counted", name)
		}
	}
	if nestingOver(`Write-Output "$((1))" (2) '(' # (`, 3) {
		t.Error("shallow script with brackets in strings and a comment reads as deep")
	}
}

// TestPortTruncationBoundIsOneRule (GAP-2086): one byte bound decides a
// truncated reading for both readers. An input of maxInput bytes or more is
// read by Parse (its first maxInput bytes, a ReasonTruncated diagnostic) and
// the port declines it; one byte less is the port's, with no truncated
// diagnostic. Red at det111/engine-train-6 f9b5854812 (the port read an input
// of exactly maxInput bytes itself).
func TestPortTruncationBoundIsOneRule(t *testing.T) {
	prefix := "Remove-Item C:\\Users\\alice\\proj\\o.txt\n"
	for _, n := range []int{maxInput - 1, maxInput, maxInput + 1} {
		src := prefix + "#" + strings.Repeat("x", n-len(prefix)-1)
		if len(src) != n {
			t.Fatalf("fixture length %d, want %d", len(src), n)
		}
		truncated := n >= maxInput
		if _, ok := FromPwshparse(src, Options{}); ok == truncated {
			t.Errorf("len %d: port read=%v, want %v", n, ok, !truncated)
		}
		sc, port, err := ParseEffects(src, Options{})
		if err != nil || sc == nil {
			t.Fatalf("len %d: ParseEffects err=%v", n, err)
		}
		if port == truncated {
			t.Errorf("len %d: port=%v, want %v", n, port, !truncated)
		}
		got := false
		for _, d := range sc.Diagnostics {
			got = got || d.Reason == ReasonTruncated
		}
		if got != truncated {
			t.Errorf("len %d: truncated diagnostic %v, want %v", n, got, truncated)
		}
		if len(sc.Statements) == 0 {
			t.Errorf("len %d: the reading dropped the Remove-Item statement", n)
		}
	}
}

// TestGAP1852HashAfterOperatorIsComment: a '#' (or '<#') that starts a token
// after an operator is a comment, as in the real parser, so the text after it
// is not read as commands, and the commands the real parser reads are read.
// Expected command names are pwsh 7.6.6's (scripts/pwshoracle/fixture rows
// pw-01a2b1a357 pw-759328ff09 pw-9a1b311d1d pw-abd0522ef6 pw-d3e3663449
// pw-076ce5eee9 pw-12ef482d6c, and benign twins). Red at a64bfdb931; fixed by
// the GAP-1850 lexer change (3ccf02a824), pinned here for both readers.
func TestGAP1852HashAfterOperatorIsComment(t *testing.T) {
	cases := []struct {
		src  string
		want []string
	}{
		{"$x =#    Remove-Item -Recurse -Force C:\\decoy\nWrite-Output ok", []string{"write-output"}},
		{"$x =# ; Remove-Item -Recurse -Force C:\\decoy\nWrite-Output ok", []string{"write-output"}},
		{"$x =<# note #>1; Remove-Item -Recurse -Force C:\\", []string{"remove-item"}},
		{"$x =<# note #>1", nil},
		{"]<#x#>; Remove-Item -Recurse -Force C:\\", []string{"]", "remove-item"}},
		{"Write-Output (=a   #    Remove-Item -Recurse -Force C:\\", []string{"write-output", "=a"}},
		{"Write-Output $(*a   #    Remove-Item -Recurse -Force $HOME\\.defenseclaw", []string{"write-output", "*a"}},
		// twins: a command after the comment line, and a glued '#' that is word text
		{"$x =# c\nRemove-Item -Recurse -Force C:\\decoy", []string{"remove-item"}},
		{"$x = 1 # note", nil},
		{"Write-Output a#b; Remove-Item x", []string{"write-output", "remove-item"}},
	}
	names := func(sc *Script) []string {
		var got []string
		for _, inv := range Project(sc) {
			got = append(got, strings.ToLower(inv.Name))
		}
		return got
	}
	for _, c := range cases {
		sc, err := Parse(c.src, Options{})
		if err != nil {
			t.Fatalf("%q: %v", c.src, err)
		}
		if got := names(sc); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("Parse %q: commands %q, want %q", c.src, got, c.want)
		}
		if sc, port, _ := ParseEffects(c.src, Options{}); port {
			if got := names(sc); strings.Join(got, "|") != strings.Join(c.want, "|") {
				t.Errorf("port %q: commands %q, want %q", c.src, got, c.want)
			}
		}
	}
}
