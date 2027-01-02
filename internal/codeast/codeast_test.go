// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/odvcencio/gotreesitter"
)

// loadsBeforeTests is GrammarLoads after package init and after every call
// that must not load a grammar.
var loadsBeforeTests int64

func TestMain(m *testing.M) {
	NormalizeLanguage("python3", "x.py")
	CheckEnvironment()
	Parse(LangPowerShell, []byte("Get-Date"))
	Parse(LangPython, []byte("a\x00"))
	Parse(LangPython, make([]byte, MaxBodyBytes+1))
	loadsBeforeTests = GrammarLoads()
	os.Exit(m.Run())
}

func TestNoGrammarLoadsBeforeTheFirstParse(t *testing.T) {
	if loadsBeforeTests != 0 {
		t.Fatalf("%d grammars loaded before the first parse, want 0", loadsBeforeTests)
	}
	mustParse(t, LangPython, "x = 1\n")
	after := GrammarLoads()
	if after < 1 {
		t.Fatalf("GrammarLoads = %d after a parse", after)
	}
	mustParse(t, LangPython, "x = 2\n")
	if got := GrammarLoads(); got != after {
		t.Fatalf("a second Python parse moved GrammarLoads from %d to %d", after, got)
	}
}

func stopOf(lang Language, src string) StopReason {
	tree, stop := parse(lang, []byte(src), 0) // no clock: -race and a loaded host are slow
	if tree != nil {
		tree.Release()
	}
	return stop
}

func mustParse(t *testing.T, lang Language, src string) {
	t.Helper()
	if stop := stopOf(lang, src); !stop.Complete() {
		t.Errorf("%s %.60q: stop %q, want a complete parse", lang, src, stop)
	}
}

var programs = map[Language]string{
	LangPython: `import json, os
from pathlib import Path

class Report:
    def __init__(self, root: Path, *, limit: int = 10) -> None:
        self.root = root

    async def rows(self):
        async for name in self.root:
            yield {"name": f"{name!r:>{10}}", "size": os.stat(name).st_size}

match os.environ.get("MODE"):
    case "a" | "b":
        print(json.dumps([x ** 2 for x in range(3) if x], indent=2))
    case _:
        raise SystemExit("""usage:
  report""")
`,
	LangJavaScript: `import fs from "node:fs";
const rows = await Promise.all(files.map(async (f) => ({ f, n: (await stat(f))?.size ?? 0 })));
class A extends B { #x = 1; static { A.y = 2 } get x() { return this.#x } }
for (const { f, n } of rows) console.log(` + "`${f}: ${n > 1 ? `big ${n}` : \"small\"}`" + `)
let re = /[/"]+/giu, v = <b title="x">{re.source}</b>
label: while (true) { break label }
`,
	LangTypeScript: `enum Level { Low = 1, High }
interface Row<T extends object = {}> { readonly id: number; value?: T }
export async function load<T extends object>(ids: number[], f: (r: Row<T>) => void): Promise<void> {
  for (const id of ids) f({ id } as unknown as Row<T>);
}
type Keys = { [K in keyof Row as ` + "`get${string & K}`" + `]: () => void };
const x = <number>Level.High satisfies number;
`,
	LangTSX: `import React from "react";
type Props = { rows: string[]; onPick?: (r: string) => void };
export const List = ({ rows, onPick }: Props): JSX.Element => (
  <ul className="list">
    {rows.map((r) => <li key={r} onClick={() => onPick?.(r)}>{r} &amp; more</li>)}
    <></>
  </ul>
);
`,
	LangRuby: `require "json"
module Tools
  class Report < Struct.new(:rows, keyword_init: true)
    def each(&block) = rows.each(&block)
    def text
      <<~TEXT
        total: #{rows.sum { |r| r[:n] }}
      TEXT
    end
  end
end
puts Tools::Report.new(rows: [{ n: 1 }]).text if __FILE__ == $0
%w[a b].each_with_index { |w, i| printf("%s %d\n", w, i) unless w =~ /\Ax+\z/i }
`,
	LangPerl: `#!/usr/bin/perl
use strict; use warnings;
my %count;
while (my $line = <STDIN>) {
    chomp $line;
    next if $line =~ m{^\s*#};
    $count{$_}++ for split /\s+/, $line;
}
foreach my $w (sort { $count{$b} <=> $count{$a} } keys %count) {
    printf "%-10s %d\n", $w, $count{$w};
}
print <<"END";
words: @{[ scalar keys %count ]}
END
__END__
anything ( after the end marker {{{
`,
}

func TestParseRealPrograms(t *testing.T) {
	for lang, src := range programs {
		mustParse(t, lang, src)
		tree, _ := Parse(lang, []byte(src))
		if tree == nil || tree.RootNode().ChildCount() == 0 {
			t.Errorf("%s: no tree", lang)
		}
		// White space and comments at either end belong to a valid program.
		comment := "# note"
		if lang.ecmaScript() {
			comment = "// note"
		}
		base := strings.TrimRight(strings.SplitAfter(src, "__END__")[0], "\n")
		if lang == LangPerl {
			base = "print 1;"
		}
		for _, variant := range []string{base, base + "\n\n \t\n", base + "\r\n", base + "\n" + comment, base + "\n" + comment + "\n", "\n\n" + base, "\uFEFF" + base} {
			mustParse(t, lang, variant)
		}
	}
}

func TestParseEmptyBodies(t *testing.T) {
	for lang := range programs {
		for _, src := range []string{"", "\n", "  \n"} {
			mustParse(t, lang, src)
		}
	}
}

func TestSyntaxErrorsAreNotComplete(t *testing.T) {
	bad := map[Language][]string{
		LangPython:     {"x = (1,\n", "def f(:\n  pass\n", "print('a'\nprint('b')\n", "x = 'open\n", "a b c\n", "if x\n  y\n"},
		LangJavaScript: {"let = = 1", "f(1, 2", "if (a {}", "`open ${a", "let a = {b: }", "function (", "var x = ;"},
		LangTypeScript: {"let x: = 1;", "interface {", "f<a(b);;)", "enum A { = }"},
		LangTSX:        {"const a = <b>", "let x: = <b/>;"},
		LangRuby:       {"def f\n", "foo(1,", "class a; end end", "x = [1, 2", "if a then b"},
		LangPerl:       {"my $x = (1, 2;", "if ($a) { print 1;", "sub { ", "$x = ] 1;"},
	}
	for lang, sources := range bad {
		for _, src := range sources {
			tree, stop := parse(lang, []byte(src), 0)
			if stop != StopSyntax {
				t.Errorf("%s %q: stop %q, want %q", lang, src, stop, StopSyntax)
			}
			if tree == nil {
				t.Errorf("%s %q: a syntax stop returns no tree", lang, src)
				continue
			}
			tree.Release()
		}
	}
}

// A walk must find a MISSING node too: it has no text and is not an ERROR.
func TestMissingNodeIsASyntaxStop(t *testing.T) {
	g := grammarFor(LangJavaScript)()
	tree, err := newParser(g.lang, 0).Parse([]byte("f(1, 2"))
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Release()
	if s := tree.RootNode().SExpr(g.lang); strings.Contains(s, "ERROR") || !strings.Contains(s, "MISSING") {
		t.Skipf("the parser no longer repairs this body with a MISSING node alone: %s", s)
	}
	if !hasErrorNode(tree.RootNode()) {
		t.Error("the walk missed a MISSING node")
	}
}

func TestPreflight(t *testing.T) {
	for _, c := range []struct {
		name, src string
		want      StopReason
	}{
		{"nul", "x = 1\x00\n", StopEncoding},
		{"nul at the start", "\x00", StopEncoding},
		{"bidi embedding", "x = 1 # \u202A\n", StopEncoding},
		{"bidi override", "x = 1 # \u202E\n", StopEncoding},
		{"bidi isolate", "x = 1 # \u2066\n", StopEncoding},
		{"bidi pop isolate", "x = 1 # \u2069\n", StopEncoding},
		{"next to the bidi ranges", "x = '\u2029\u202F\u2065\u206A'\n", StopNone},
		{"other scripts", "x = 'é ש 漢 😀'\n", StopNone},
		{"longest body", strings.Repeat("#", MaxBodyBytes), StopNone},
		{"one byte over", strings.Repeat("#", MaxBodyBytes+1), StopLimit},
	} {
		if got := stopOf(LangPython, c.src); got != c.want {
			t.Errorf("%s: stop %q, want %q", c.name, got, c.want)
		}
	}
	for _, lang := range []Language{LangUnknown, LangPowerShell, 200} {
		if got := stopOf(lang, "x"); got != StopUnsupported {
			t.Errorf("%s: stop %q, want %q", lang, got, StopUnsupported)
		}
	}
}

func fill(unit string, size int) string { return strings.Repeat(unit, size/len(unit)) }

// denseValid bodies need about 120,000 to 145,000 iterations, just under the limit.
var denseValid = map[Language]string{
	LangPython:     fill("f(a,b)\n", 50000),
	LangJavaScript: fill("f(a,b);", 48000),
	LangTypeScript: fill("let a:b=1;", MaxBodyBytes),
	LangTSX:        fill("async(a)=>1;", MaxBodyBytes-16),
	LangRuby:       fill("a=1\n", 32000),
	LangPerl:       fill("$a=1;\n", 32000),
}

func TestWorkLimitsFitDenseBodies(t *testing.T) {
	t.Parallel()
	for lang, src := range denseValid {
		tree, stop := parse(lang, []byte(src), 0)
		if stop != StopNone {
			t.Errorf("%s: stop %q", lang, stop)
			continue
		}
		if n := tree.ParseRuntime().Iterations; n < maxParseIterations/2 {
			t.Errorf("%s: %d iterations is too few to test a limit of %d", lang, n, maxParseIterations)
		}
		tree.Release()
	}
	// Twice as dense, and still valid: the work limit, not the memory budget
	// or the clock, decides.
	for lang, src := range map[Language]string{LangPython: fill("a;", MaxBodyBytes-2) + "\n", LangJavaScript: fill("a\n", MaxBodyBytes), LangRuby: fill("a=1\n", MaxBodyBytes)} {
		g := grammarFor(lang)()
		tree, err := newParser(g.lang, 0).Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := tree.ParseStopReason(); got != gotreesitter.ParseStopIterationLimit {
			t.Errorf("%s: gotreesitter stopped with %q, want the iteration limit", lang, got)
		}
		tree.Release()
		if got := stopOf(lang, src); got != StopLimit {
			t.Errorf("%s: stop %q, want %q", lang, got, StopLimit)
		}
	}
}

// gotreesitter keeps parser buffers between parses and charges them to the
// next budget. Bodies that fill the buffers must not change a later outcome.
func TestOutcomeDoesNotDependOnEarlierBodies(t *testing.T) {
	hostile := []string{"-,", "a?b:", ";\n"}
	for lang, dense := range denseValid {
		t.Run(lang.String(), func(t *testing.T) {
			t.Parallel()
			for _, unit := range hostile {
				// Without work limits, as far as the memory budget goes.
				p := newParser(grammarFor(lang)().lang, 0)
				p.SetParseWorkLimits(gotreesitter.ParseWorkLimits{NodeLimit: 250_000})
				tree, err := p.Parse([]byte(fill(unit, MaxBodyBytes/2)))
				if err != nil {
					t.Fatal(err)
				}
				tree.Release()
				mustParse(t, lang, dense)
				mustParse(t, lang, programs[lang])
			}
		})
	}
}

// Thousands of siblings or levels must cost linear time and no stack.
func TestWideAndDeepTrees(t *testing.T) {
	t.Parallel()
	wide := map[Language]string{LangPython: "#\n", LangJavaScript: "//\n", LangTypeScript: "/**/", LangTSX: "//\n", LangRuby: "#\n", LangPerl: "#\n"}
	for lang, unit := range wide {
		mustParse(t, lang, fill(unit, MaxBodyBytes))
	}
	const levels = 20000
	mustParse(t, LangPython, strings.Repeat("(", levels)+"1"+strings.Repeat(")", levels))
	mustParse(t, LangJavaScript, strings.Repeat("(", levels)+"1"+strings.Repeat(")", levels))
	mustParse(t, LangTSX, strings.Repeat("<a>", 5000)+strings.Repeat("</a>", 5000))
	for lang := range programs {
		if got := stopOf(lang, strings.Repeat("(", 30000)); got.Complete() {
			t.Errorf("%s: 30000 open parentheses are a complete parse", lang)
		}
	}
}

func TestPerlScannerWorkIsBounded(t *testing.T) {
	t.Parallel()
	for src, want := range map[string]StopReason{
		"$a=1;" + strings.Repeat(" ", 30<<10):        StopNone,
		fill("$a=1;", MaxBodyBytes):                  StopLimit, // one line of 64 KiB
		fill("$a=1;\n", 32000):                       StopNone,
		fill("<<A\n", MaxBodyBytes):                  StopLimit, // 16384 heredocs without an end
		fill("$x = 1 << 2;\n", 2000) + "print $x;\n": StopNone,
	} {
		if got := stopOf(LangPerl, src); got != want {
			t.Errorf("%.20q (%d bytes): stop %q, want %q", src, len(src), got, want)
		}
	}
}

// The wall-clock backstop ends a parse whose scanner work no limit counts.
func TestTimeoutBackstop(t *testing.T) {
	tree, stop := parse(LangJavaScript, []byte(fill("a/*", MaxBodyBytes)), 50_000)
	if tree != nil || stop != StopTimeout {
		t.Fatalf("tree %v, stop %q; want no tree and %q", tree != nil, stop, StopTimeout)
	}
}

// An operator's or user's environment must not loosen a limit. gotreesitter
// reads its variables once per process, so a child process checks it.
func TestEnvironmentCannotLoosenTheLimits(t *testing.T) {
	t.Parallel()
	const child = "CODEAST_LIMIT_CHILD"
	if os.Getenv(child) != "" {
		g := grammarFor(LangPython)()
		p := newParser(g.lang, 0)
		tree, err := p.Parse([]byte("x = 1\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := tree.ParseRuntime().MemoryBudgetBytes; got != MaxParseMemoryBytes {
			t.Errorf("memory budget %d, want %d", got, MaxParseMemoryBytes)
		}
		tree.Release()
		// This body reaches the budget long before a work limit.
		p.SetParseWorkLimits(gotreesitter.ParseWorkLimits{})
		tree, err = p.Parse([]byte(fill("-,", MaxBodyBytes)))
		if err != nil {
			t.Fatal(err)
		}
		if got := tree.ParseStopReason(); got != gotreesitter.ParseStopMemoryBudget {
			t.Errorf("stop %q, want the memory budget", got)
		}
		tree.Release()
		if got := stopOf(LangPython, fill("a;", MaxBodyBytes)); got != StopLimit {
			t.Errorf("stop %q for a body over the work limit, want %q", got, StopLimit)
		}
		mustParse(t, LangPython, programs[LangPython])
		return
	}
	for _, environ := range [][]string{
		{"GOT_PARSE_MEMORY_BUDGET_MB=4096", "GOT_PARSE_NODE_LIMIT_SCALE=100", "GOT_PARSE_MEMORY_HARD_CEILING_MB=0"},
		{"GOT_PARSE_MEMORY_BUDGET_MB=0"},
		{"GOT_PARSE_MEMORY_BUDGET_MB=1"},
	} {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestEnvironmentCannotLoosenTheLimits$", "-test.timeout=60s")
		cmd.Env = append(append(os.Environ(), child+"=1"), environ...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v: %v\n%s", environ, err, out)
		}
	}
}

func TestCheckEnvironmentNamesGotreesitterVariables(t *testing.T) {
	got := gotreesitterVariables([]string{"PATH=/bin", "GTS_DISPATCHER_CENSUS=1", "GOT_PARSE_MEMORY_BUDGET_MB=1", "GOTREESITTER_X=", "GOTHAM=1", "=C:=C:\\", "got_glr_forest=0"})
	want := []string{"GOTREESITTER_X", "GOT_PARSE_MEMORY_BUDGET_MB", "GTS_DISPATCHER_CENSUS", "got_glr_forest"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	t.Setenv("GOT_C_RECOVERY", "0")
	if got := CheckEnvironment(); !slices.Contains(got, "GOT_C_RECOVERY") {
		t.Errorf("CheckEnvironment = %q misses a set variable", got)
	}
}

func TestNormalizeLanguage(t *testing.T) {
	for _, c := range []struct {
		program, file string
		want          Language
	}{
		{"python", "", LangPython}, {"/usr/bin/python3.11", "", LangPython}, {"python3.13t", "", LangPython},
		{`C:\Python312\Python.EXE`, "", LangPython}, {"pypy3", "", LangPython}, {"python", "x.js", LangPython},
		{"node", "", LangJavaScript}, {"node20", "", LangJavaScript}, {"node", "a.ts", LangTypeScript}, {"node", "a.py", LangJavaScript},
		{"deno", "", LangTypeScript}, {"bun", "a.tsx", LangTSX}, {"bun", "a.mjs", LangJavaScript}, {"tsx", "", LangTSX}, {"tsx", "a.ts", LangTypeScript},
		{"ruby3.2", "", LangRuby}, {"perl5.36.0", "", LangPerl}, {"pwsh", "", LangPowerShell}, {"powershell.exe", "", LangPowerShell}, {"pwsh-7", "", LangPowerShell},
		{"", "dir.d/a.PY", LangPython}, {"", `C:\x\a.cts`, LangTypeScript}, {"", "a.rb", LangRuby}, {"", "a.pm", LangPerl}, {"", "a.psm1", LangPowerShell},
		{"cat", "a.py", LangPython},
		{"", "", LangUnknown}, {"bash", "", LangUnknown}, {"python-config", "", LangUnknown}, {"python3-config", "", LangUnknown},
		{"", ".py", LangUnknown}, {"", "py", LangUnknown}, {"", "a.py/readme", LangUnknown}, {"7z", "", LangUnknown},
	} {
		if got := NormalizeLanguage(c.program, c.file); got != c.want {
			t.Errorf("NormalizeLanguage(%q, %q) = %s, want %s", c.program, c.file, got, c.want)
		}
	}
}

func FuzzParse(f *testing.F) {
	for lang, src := range programs {
		f.Add(uint8(lang), []byte(src))
	}
	f.Fuzz(func(t *testing.T, lang uint8, src []byte) {
		tree, stop := Parse(Language(lang%8), src)
		if stop == StopInternal {
			t.Errorf("the parser panicked or did not load")
		}
		if (tree == nil) != (stop != StopNone && stop != StopSyntax) {
			t.Errorf("stop %q with tree %v", stop, tree != nil)
		}
		if tree != nil {
			tree.Release()
		}
	})
}
