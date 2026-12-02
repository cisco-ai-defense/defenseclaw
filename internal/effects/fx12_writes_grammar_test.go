// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"strings"
	"testing"
)

// TestGAP2334PrintfOutputGrammar: printf FORMAT [ARG...] prints what its
// escapes and %s say, so the text it pipes is the exact input of the next
// command (rel-1-0-10 GAP-2334). At afe9468760 any backslash or % made the
// output not exact. Forms outside the closed grammar, and every escape where
// printf implementations differ, stay not exact; echo -e stays not exact
// (dash, macOS /bin/sh and /bin/echo print -e as text).
func TestGAP2334PrintfOutputGrammar(t *testing.T) {
	exact := []struct {
		args []string
		want string
	}{
		{[]string{`a\nx\n.\nw\nq\n`}, "a\nx\n.\nw\nq\n"},
		{[]string{`%s\n`, "1d", "w", "q"}, "1d\nw\nq\n"},
		{[]string{"--", `%s %s\n`, "a", "b", "c"}, "a b\nc \n"},
		{[]string{`100%%\t\\\101\n`}, "100%\t\\A\n"},
		{[]string{`\044a\nx\n.\nwq\n`}, "$a\nx\n.\nwq\n"},
		{[]string{"plain"}, "plain"},
		{[]string{"no conversion", "extra"}, "no conversion"},
		{[]string{`%s`}, ""},
	}
	for _, c := range exact {
		got, ok := printfOutput(c.args)
		if !ok || got != c.want {
			t.Errorf("printf %q = %q, %v; want %q, true", c.args, got, ok, c.want)
		}
	}
	for _, args := range [][]string{
		{`%d\n`, "1"}, {`%5s`, "x"}, {`%b`, `a\n`}, {`\x41`}, {`\u0041`}, {`a\c`}, {`a\`}, {`%`},
		{"-v", "x", "y"}, {}, {`\e[0m`}, {`say \"hi\"`}, {`it\'s`}, {`\0101`}, {`\1011`}, {`w a\0b\n`}, {`\000`},
	} {
		if got, ok := printfOutput(args); ok {
			t.Errorf("printf %q = %q, true; want not exact", args, got)
		}
	}
	w := func(v string) Word { return Word{Value: v, Static: true} }
	for _, args := range [][]Word{{w(`a\nb`)}, {w("-e"), w(`a\nb`)}, {w("-ne"), w(`a\nb`)}} {
		if got, ok := exactOutput("echo", args, nil, nil); ok {
			t.Errorf("echo %v = %q, true; want not exact", args, got)
		}
	}
	if got, ok := exactOutput("printf", []Word{w(`%s\n`), {Value: "*", Static: true, Glob: true}}, nil, nil); ok {
		t.Errorf("printf %%s\\n * = %q, true; want not exact (the shell expands the glob)", got)
	}
	if got, ok := exactOutput("printf", []Word{w(`%s\n`), w("x"), w("y")}, nil, nil); !ok || got != "x\ny\n" {
		t.Errorf(`printf %%s\n x y = %q, %v`, got, ok)
	}
}

// TestGAP2334CanonicalCodeLiterals: the literal spellings of each inline-code
// language read as the plain quoted literal of the same value; comments,
// plain strings and interpolating literals are left as written.
func TestGAP2334CanonicalCodeLiterals(t *testing.T) {
	cases := []struct{ program, code, want string }{
		// Perl q and qq with each delimiter kind.
		{"perl", `open(F,q(>),q(/p/x)); close F`, `open(F,'>','/p/x'); close F`},
		{"perl", `open(F, q{>>}, q[/p/x])`, `open(F, '>>', '/p/x')`},
		{"perl", `open F, q[>], q!/p/x!`, `open F, '>', '/p/x'`},
		{"perl", `open(F, q<x>); $s =~ m{q(a)}; tr/q(/x/; y{a}{q(b)}; $r = qr!q(c)!; $s =~ s {q(d)} {q(e)}g; print q(/p/x)`, `open(F, 'x'); $s =~ m{q(a)}; tr/q(/x/; y{a}{q(b)}; $r = qr!q(c)!; $s =~ s {q(d)} {q(e)}g; print '/p/x'`},
		{"perl", `open(F, ">", qq(/p/$n))`, `open(F, ">", "/p/$n")`},
		{"perl", `open(F, ">", q (/p/x))`, `open(F, ">", '/p/x')`},
		{"perl", `copy(q(a), q(/p/(x)))`, `copy('a', '/p/(x)')`},
		{"perl", `print q(it's)`, `print "it's"`},
		{"perl", `$h->q(1); %q = (); $q{x}=1; my @l = qw(a b); s/q(x)/y/; # q(c)`, `$h->q(1); %q = (); $q{x}=1; my @l = qw(a b); s/q(x)/y/; # q(c)`},
		{"perl", `print "q(/p/x)"; print q(a\)b)`, `print "q(/p/x)"; print q(a\)b)`},
		// Ruby %q / %Q.
		{"ruby", `File.write(%q(/p/x), "y")`, `File.write('/p/x', "y")`},
		{"ruby", `File.open(%Q{/p/#{n}}, %q(w))`, `File.open("/p/#{n}", 'w')`},
		// Python string prefixes, any case; raw backslashes doubled.
		{"python3", `import shutil; shutil.copy('x', r'/p/x')`, `import shutil; shutil.copy('x', '/p/x')`},
		{"python", `open(R"C:\p\x", 'w')`, `open("C:\\p\\x", 'w')`},
		{"python3", `open(rb'/p/x','wb'); open(Br"/p/y",u'a'); open(f'/p/z', 'w')`, `open('/p/x','wb'); open("/p/y",'a'); open('/p/z', 'w')`},
		{"python3", `open(f'/p/{n}', 'w'); x = r'\''; s = '''r'a' '''`, `open(f'/p/{n}', 'w'); x = r'\''; s = '''r'a' '''`},
		{"python3", `print('r"a"') # r'b'` + "\n" + `bar(r'c')`, `print('r"a"') # r'b'` + "\n" + `bar('c')`},
		{"python3", `for r in x: open(r)`, `for r in x: open(r)`},
		// JavaScript backticks without interpolation.
		{"node", "require('fs').writeFileSync(`/p/x`, 'y') // `/q`", "require('fs').writeFileSync('/p/x', 'y') // `/q`"},
		{"node", "fs.writeFileSync(`/p/${n}`, 'y')", "fs.writeFileSync(`/p/${n}`, 'y')"},
		// Other programs are not read.
		{"php", `fopen(q(/p/x))`, `fopen(q(/p/x))`},
		// A non-ASCII identifier byte or a package name before q: no literal.
		{"perl", `sub éq{ unlink "/p/x" } éq();`, `sub éq{ unlink "/p/x" } éq();`},
		{"perl", `Foo::q(unlink "/p/x"); Foo'q(1)`, `Foo::q(unlink "/p/x"); Foo'q(1)`},
		// Left open: copied as written, in one scan.
		{"perl", `print q(a; open(F, q(>), q(/p/x))`, `print q(a; open(F, q(>), q(/p/x))`},
		{"perl", strings.Repeat("q(", 8000), strings.Repeat("q(", 8000)},
		{"ruby", `x = %q(a`, `x = %q(a`},
		{"node", "x = `a", "x = `a"},
		{"python3", `x = r`, `x = r`},
	}
	for _, c := range cases {
		if got := CanonicalCodeLiterals(c.program, c.code); got != c.want {
			t.Errorf("%s %q:\n got %q\nwant %q", c.program, c.code, got, c.want)
		}
	}
}
