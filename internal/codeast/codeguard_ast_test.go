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

package codeast

import (
	"strings"
	"testing"
	"time"
)

func cgHasRule(res CodeGuardASTResult, ruleID string) bool {
	for _, f := range res.Findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func cgHasRuleAt(res CodeGuardASTResult, ruleID string, line int) bool {
	for _, f := range res.Findings {
		if f.RuleID == ruleID && f.Line == line {
			return true
		}
	}
	return false
}

func TestAnalyzeCodeGuardPythonRules(t *testing.T) {
	t.Run("comment docstring and string immunity", func(t *testing.T) {
		src := strings.Join([]string{
			`"""`,
			`Docstring mentioning os.system(cmd), ../etc/passwd, hashlib.md5(x), pickle.loads(b)`,
			`"""`,
			`# os.system(cmd)`,
			`# subprocess.run(cmd, shell=True)`,
			`# yaml.load(data)`,
			`# cursor.execute(f"SELECT {x}")`,
			`# hashlib.sha1(b"x")`,
			`msg = "eval(x) os.system(y) hashlib.md5(z) pickle.loads(w)"`,
			`print("Loading...\n")`,
			`from ..pkg import helper`,
			`def f():`,
			`    """Function docstring mentioning ../etc/passwd and os.system(x)"""`,
			`    return 1`,
		}, "\n")
		res := AnalyzeCodeGuard(".py", src)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		if len(res.Findings) != 0 {
			t.Fatalf("expected 0 findings on comments/docstrings/strings, got %+v", res.Findings)
		}
	})

	t.Run("multiline and aliased exec and shell true", func(t *testing.T) {
		src := strings.Join([]string{
			`import os as o`,
			`from subprocess import run as r, call as c`,
			`o.`,
			`  system(cmd)`,
			`r(`,
			`  cmd,`,
			`  shell=True,`,
			`)`,
			`r(["ls", "-l"])`,
			`r(cmd, shell=False)`,
			`c(cmd)`,
		}, "\n")
		res := AnalyzeCodeGuard(".PY", src)
		if !res.Handled {
			t.Fatal("expected Handled=true for .PY")
		}
		if !cgHasRuleAt(res, "CG-EXEC-001", 3) {
			t.Errorf("missing multiline aliased os.system CG-EXEC-001 at line 3: %+v", res.Findings)
		}
		if !cgHasRuleAt(res, "CG-EXEC-002", 5) {
			t.Errorf("missing multiline aliased subprocess.run shell=True CG-EXEC-002 at line 5: %+v", res.Findings)
		}
		if !cgHasRuleAt(res, "CG-EXEC-001", 11) {
			t.Errorf("missing aliased subprocess.call CG-EXEC-001 at line 11: %+v", res.Findings)
		}
		if cgHasRuleAt(res, "CG-EXEC-001", 9) || cgHasRuleAt(res, "CG-EXEC-002", 9) {
			t.Errorf("safe list-form subprocess.run fired: %+v", res.Findings)
		}
		if cgHasRuleAt(res, "CG-EXEC-002", 10) {
			t.Errorf("shell=False fired CG-EXEC-002: %+v", res.Findings)
		}
	})

	t.Run("deserialization safe vs unsafe", func(t *testing.T) {
		safe := strings.Join([]string{
			`import yaml`,
			`from yaml import SafeLoader as SL, load as yload`,
			`yaml.safe_load(data)`,
			`yaml.load(data, Loader=yaml.SafeLoader)`,
			`yaml.load(data, yaml.CSafeLoader)`,
			`yload(data, Loader=SL)`,
		}, "\n")
		res := AnalyzeCodeGuard(".py", safe)
		if !res.Handled || len(res.Findings) != 0 {
			t.Fatalf("safe YAML loaders fired: handled=%v findings=%+v", res.Handled, res.Findings)
		}

		unsafe := strings.Join([]string{
			`import pickle as p`,
			`import yaml as y`,
			`from yaml import SafeLoader as SL`,
			`p.loads(blob)`,
			`y.load(data)`,
			`y.load(data, Loader=y.Loader)`,
			`y.unsafe_load(data)`,
			`SL = y.UnsafeLoader`,
			`y.load(data, Loader=SL)`,
		}, "\n")
		ures := AnalyzeCodeGuard(".py", unsafe)
		if !ures.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, wantLine := range []int{4, 5, 6, 7, 9} {
			if !cgHasRuleAt(ures, "CG-DESER-001", wantLine) {
				t.Errorf("missing CG-DESER-001 at line %d: %+v", wantLine, ures.Findings)
			}
		}
	})

	t.Run("sql injection vs parameterized", func(t *testing.T) {
		safe := strings.Join([]string{
			`cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))`,
			`cursor.execute("SELECT * " + "FROM users")`,
		}, "\n")
		if res := AnalyzeCodeGuard(".py", safe); !res.Handled || cgHasRule(res, "CG-SQL-001") {
			t.Fatalf("safe SQL fired CG-SQL-001: %+v", res)
		}

		unsafe := strings.Join([]string{
			`cursor.execute(f"SELECT * FROM users WHERE id = {uid}")`,
			`cursor.execute("SELECT * FROM users WHERE id = %s" % uid)`,
			`cursor.execute("SELECT * FROM users WHERE id = {}".format(uid))`,
			`cursor.execute("SELECT * FROM users WHERE id = " + uid)`,
		}, "\n")
		res := AnalyzeCodeGuard(".py", unsafe)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, wantLine := range []int{1, 2, 3, 4} {
			if !cgHasRuleAt(res, "CG-SQL-001", wantLine) {
				t.Errorf("missing CG-SQL-001 at line %d: %+v", wantLine, res.Findings)
			}
		}
	})

	t.Run("crypto weak hash vs usedforsecurity false", func(t *testing.T) {
		src := strings.Join([]string{
			`import hashlib as h`,
			`from hashlib import md5 as m`,
			`h.md5(data, usedforsecurity=False)`,
			`m(data, usedforsecurity=False)`,
			`h.sha256(data)`,
			`h.md5(data)`,
			`m(data)`,
			`h.sha1(data)`,
			`h.new("md5", data)`,
		}, "\n")
		res := AnalyzeCodeGuard(".py", src)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, safeLine := range []int{3, 4, 5} {
			if cgHasRuleAt(res, "CG-CRYPTO-001", safeLine) {
				t.Errorf("safe hash at line %d fired CG-CRYPTO-001: %+v", safeLine, res.Findings)
			}
		}
		for _, weakLine := range []int{6, 7, 8, 9} {
			if !cgHasRuleAt(res, "CG-CRYPTO-001", weakLine) {
				t.Errorf("weak hash at line %d missed CG-CRYPTO-001: %+v", weakLine, res.Findings)
			}
		}
	})

	t.Run("path traversal", func(t *testing.T) {
		src := strings.Join([]string{
			`import os`,
			`from pathlib import Path`,
			`p1 = open("../../etc/passwd")`,
			`p2 = os.path.join(base, "..", name)`,
			`p3 = Path(base, "..", "secret")`,
			`p4 = r"..\notes\\secret"`,
		}, "\n")
		res := AnalyzeCodeGuard(".py", src)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, wantLine := range []int{3, 4, 5, 6} {
			if !cgHasRuleAt(res, "CG-PATH-001", wantLine) {
				t.Errorf("missing CG-PATH-001 at line %d: %+v", wantLine, res.Findings)
			}
		}
	})
}

func TestAnalyzeCodeGuardJSTSTSXRules(t *testing.T) {
	t.Run("comments strings and inline/const RegExp exec immunity", func(t *testing.T) {
		src := strings.Join([]string{
			`// eval(x); child_process.exec(cmd); crypto.createHash('md5')`,
			`/* ../../etc/passwd */`,
			`import { helper } from "../lib/helper.js";`,
			`export * from "../lib/index.js";`,
			`const lib = require("../lib/mod.js");`,
			`const dyn = await import("../lib/lazy.js");`,
			`const label = "Loading...\n eval(x) child_process.exec(cmd)";`,
			`const m1 = /^(\d+)$/.exec(input);`,
			`const m2 = (new RegExp("\\w+")).exec(input);`,
			`const re = /^INFO\s+(.+)$/;`,
			`const m3 = re.exec(input);`,
			`db.query("SELECT * FROM users WHERE id = $1", [id]);`,
		}, "\n")
		for _, ext := range []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".TSX"} {
			res := AnalyzeCodeGuard(ext, src)
			if !res.Handled {
				t.Errorf("%s: expected Handled=true", ext)
			}
			if len(res.Findings) != 0 {
				t.Errorf("%s: expected 0 findings, got %+v", ext, res.Findings)
			}
		}
	})

	t.Run("aliased child_process, crypto, SQLi, dynamic require traversal", func(t *testing.T) {
		src := strings.Join([]string{
			`import { exec as run } from "node:child_process";`,
			`import { createHash as ch } from "node:crypto";`,
			`import path from "node:path";`,
			`run(cmd);`,
			`ch(`,
			`  "md5"`,
			`);`,
			"db.query(`SELECT * FROM users WHERE id = ${uid}`);",
			`db.execute("SELECT * FROM users WHERE id = " + uid);`,
			"const plugin = require(`../plugins/${name}`);",
			`const target = path.join(root, "..", userFile);`,
		}, "\n")
		res := AnalyzeCodeGuard(".MJS", src)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		if !cgHasRuleAt(res, "CG-EXEC-001", 4) {
			t.Errorf("missing aliased exec CG-EXEC-001 at line 4: %+v", res.Findings)
		}
		if !cgHasRuleAt(res, "CG-CRYPTO-001", 5) {
			t.Errorf("missing multiline aliased createHash CG-CRYPTO-001 at line 5: %+v", res.Findings)
		}
		if !cgHasRuleAt(res, "CG-SQL-001", 8) || !cgHasRuleAt(res, "CG-SQL-001", 9) {
			t.Errorf("missing CG-SQL-001 at lines 8/9: %+v", res.Findings)
		}
		if !cgHasRuleAt(res, "CG-PATH-001", 10) || !cgHasRuleAt(res, "CG-PATH-001", 11) {
			t.Errorf("missing CG-PATH-001 at lines 10/11: %+v", res.Findings)
		}
	})

	t.Run("inline RegExp exec fails closed when tampered or shadowed", func(t *testing.T) {
		tampered := `RegExp.prototype.exec = cp.exec; /x/.exec(cmd);`
		if res := AnalyzeCodeGuard(".js", tampered); !res.Handled || !cgHasRule(res, "CG-EXEC-001") {
			t.Fatalf("tampered inline regex did not fire CG-EXEC-001: %+v", res)
		}
		shadowed := `const RegExp = () => cp; (new RegExp("x")).exec(cmd);`
		if res := AnalyzeCodeGuard(".js", shadowed); !res.Handled || !cgHasRule(res, "CG-EXEC-001") {
			t.Fatalf("shadowed inline RegExp did not fire CG-EXEC-001: %+v", res)
		}
	})
}

func TestAnalyzeCodeGuardRubyAndPerlRules(t *testing.T) {
	t.Run("ruby", func(t *testing.T) {
		safe := strings.Join([]string{
			`# system(cmd) Digest::MD5.hexdigest(x) "../etc/passwd"`,
			`require_relative '../lib/helper'`,
			`require '../lib/other'`,
			`msg = "system(cmd) eval(x)"`,
			`db.execute("SELECT * FROM users WHERE id = ?", [id])`,
		}, "\n")
		if res := AnalyzeCodeGuard(".rb", safe); !res.Handled || len(res.Findings) != 0 {
			t.Fatalf("ruby safe code fired: %+v", res)
		}

		unsafe := strings.Join([]string{
			"out = `whoami`",
			`system(cmd)`,
			`Open3.capture3(cmd)`,
			`db.execute("SELECT * FROM users WHERE id = #{uid}")`,
			`h = Digest::MD5.hexdigest(pw)`,
			`f = File.read("../../etc/passwd")`,
			`p = File.join(base, "..", name)`,
		}, "\n")
		res := AnalyzeCodeGuard(".RB", unsafe)
		if !res.Handled {
			t.Fatal("expected Handled=true for .RB")
		}
		for _, want := range []struct {
			rule string
			line int
		}{
			{"CG-EXEC-001", 1},
			{"CG-EXEC-001", 2},
			{"CG-EXEC-001", 3},
			{"CG-SQL-001", 4},
			{"CG-CRYPTO-001", 5},
			{"CG-PATH-001", 6},
			{"CG-PATH-001", 7},
		} {
			if !cgHasRuleAt(res, want.rule, want.line) {
				t.Errorf("ruby missing %s at line %d: %+v", want.rule, want.line, res.Findings)
			}
		}
	})

	t.Run("perl", func(t *testing.T) {
		safe := strings.Join([]string{
			`# system($cmd); "../etc/passwd"`,
			`use strict;`,
			`require '../lib/Helper.pm';`,
			`my $s = 'system($cmd) eval($x)';`,
			`eval { risky_op(); };`,
			`$dbh->prepare('SELECT * FROM users WHERE id = ?');`,
		}, "\n")
		if res := AnalyzeCodeGuard(".pl", safe); !res.Handled || len(res.Findings) != 0 {
			t.Fatalf("perl safe code fired: %+v", res)
		}

		unsafe := strings.Join([]string{
			"my $out = `id`;",
			`system($cmd);`,
			`eval $code;`,
			`$dbh->do("SELECT * FROM users WHERE id = $uid");`,
			`my $p = "../../etc/passwd";`,
			`my $j = File::Spec->catfile($base, '..', $name);`,
		}, "\n")
		res := AnalyzeCodeGuard(".PM", unsafe)
		if !res.Handled {
			t.Fatal("expected Handled=true for .PM")
		}
		for _, want := range []struct {
			rule string
			line int
		}{
			{"CG-EXEC-001", 1},
			{"CG-EXEC-001", 2},
			{"CG-EXEC-001", 3},
			{"CG-SQL-001", 4},
			{"CG-PATH-001", 5},
			{"CG-PATH-001", 6},
		} {
			if !cgHasRuleAt(res, want.rule, want.line) {
				t.Errorf("perl missing %s at line %d: %+v", want.rule, want.line, res.Findings)
			}
		}
	})
}

func TestAnalyzeCodeGuardFailClosedAndUnsupported(t *testing.T) {
	for _, ext := range []string{".go", ".java", ".php", ".json", ".yaml", ".sh", ".ps1", ""} {
		if res := AnalyzeCodeGuard(ext, "os.system(cmd)\n"); res.Handled {
			t.Errorf("unsupported ext %q returned Handled=true", ext)
		}
	}
	// Syntax error -> Handled=false (fail-closed)
	if res := AnalyzeCodeGuard(".py", "def bad(:\n  os.system(cmd)\n"); res.Handled {
		t.Error("syntax-broken python returned Handled=true")
	}
	if res := AnalyzeCodeGuard(".js", "const re = /x/;\nconst s = \"open\nre.exec(cmd);\n"); res.Handled {
		t.Error("unterminated JS string returned Handled=true")
	}
	// Encoding anomalies (NUL, bidi) -> Handled=false
	if res := AnalyzeCodeGuard(".py", "x = 1\x00os.system(cmd)\n"); res.Handled {
		t.Error("NUL byte returned Handled=true")
	}
	if res := AnalyzeCodeGuard(".js", "const a = '\u202e'; eval(x);\n"); res.Handled {
		t.Error("bidi control returned Handled=true")
	}
	// Over 1 MiB -> Handled=false
	huge := strings.Repeat("x = 1\n", 200_000)
	if res := AnalyzeCodeGuard(".py", huge); res.Handled {
		t.Error("over-1MiB file returned Handled=true")
	}
}

func TestAnalyzeCodeGuardJSRegExpProofR01ToR15AndNamedFnExpr(t *testing.T) {
	lines := func(l ...string) string { return strings.Join(l, "\n") }
	for _, row := range []struct {
		id, content string
		fires       bool
	}{
		{"R01-catch-binding", `const re = /x/; try { throw cp } catch (re) { re.exec(cmd) }`, true},
		{"R02-default-param", `const re = /x/; function f(re = cp) { return re.exec(cmd) }`, true},
		{"R03-nested-destructure", `const re = /x/; function f({value: re}) { return re.exec(cmd) }`, true},
		{"R04-regexp-or-cp", `const re = new RegExp("x") || cp; re.exec(cmd)`, true},
		{"R05-regexp-param-shadow", `function f(RegExp) { const re = new RegExp("x"); return re.exec(cmd) }`, true},
		{"R06-eval-property-write", `const re = /x/; eval("re.exec = require('child_process').exec"); re.exec(cmd);`, true},
		{"R07-eval-prototype-write", `const re = /x/; eval("RegExp.prototype.exec = require('child_process').exec"); re.exec(cmd);`, true},
		{"R08-benign-leading-import", lines(`import fs from 'fs'`, `const re = /x/;`, `re.exec(cmd);`), false},
		{"R09-benign-leading-call", lines(`console.log('ok')`, `const re = /x/;`, `re.exec(cmd);`), false},
		{"R10-benign-literal", `const re = /x/; re.exec(cmd);`, false},
		{"R11-benign-constructor", `const re = new RegExp("x"); re.exec(cmd);`, false},
		{"R12-control-command", `const cp = require("child_process"); cp.exec(cmd);`, true},
		{"R13-bracket-prototype-write", lines(
			`const re = /x/;`,
			`re.constructor["prototype"]["exec"] = require("child_process").exec;`,
			`re.exec(cmd);`), true},
		{"R14-benign-object-shorthand", lines(`const re = /x/;`, `const obj = {re};`, `re.exec(cmd);`), false},
		{"R15-benign-log-argument", lines(`const re = /x/;`, `console.log(re);`, `re.exec(cmd);`), false},
		{"named-fn-expr-shadow", `const re = /x/; const f = function re() { return re.exec(cmd); };`, true},
		{"object-assign-mutate", `const re = /x/; Object.assign(re, { exec: cp.exec }); re.exec(cmd);`, true},
	} {
		t.Run(row.id, func(t *testing.T) {
			res := AnalyzeCodeGuard(".js", row.content)
			if !res.Handled {
				t.Fatalf("%s: expected Handled=true", row.id)
			}
			if got := cgHasRule(res, "CG-EXEC-001"); got != row.fires {
				t.Fatalf("%s: CG-EXEC-001 fired=%v, want %v (findings=%+v)", row.id, got, row.fires, res.Findings)
			}
		})
	}
}

func TestAnalyzeCodeGuardPythonFStringStatementAndParamShadowLoader(t *testing.T) {
	// Standalone f-string statement with interpolated os.system must still fire.
	res := AnalyzeCodeGuard(".py", `f"{os.system(cmd)}"`+"\n")
	if !res.Handled || !cgHasRule(res, "CG-EXEC-001") {
		t.Fatalf("f-string statement os.system did not fire: %+v", res)
	}
	// Parameter shadowing imported SafeLoader must not suppress CG-DESER-001.
	shadow := strings.Join([]string{
		`import yaml`,
		`from yaml import SafeLoader as SL`,
		`def load_it(data, SL):`,
		`    return yaml.load(data, Loader=SL)`,
	}, "\n")
	sres := AnalyzeCodeGuard(".py", shadow)
	if !sres.Handled || !cgHasRule(sres, "CG-DESER-001") {
		t.Fatalf("parameter-shadowed SafeLoader did not fire CG-DESER-001: %+v", sres)
	}
}

func TestAnalyzeCodeGuardRubyPerlExtraForms(t *testing.T) {
	rb := strings.Join([]string{
		`out = %x{whoami}`,
		`eval(code)`,
		`require_relative "../plugins/#{name}"`,
		`db.query("SELECT * FROM t WHERE id = " + uid)`,
	}, "\n")
	rres := AnalyzeCodeGuard(".rb", rb)
	if !rres.Handled || !cgHasRuleAt(rres, "CG-EXEC-001", 1) || !cgHasRuleAt(rres, "CG-EXEC-001", 2) ||
		!cgHasRuleAt(rres, "CG-PATH-001", 3) || !cgHasRuleAt(rres, "CG-SQL-001", 4) {
		t.Fatalf("ruby extra forms findings = %+v", rres.Findings)
	}

	pl := strings.Join([]string{
		`my $out = qx{id};`,
		`exec($cmd);`,
		`require "../plugins/$name";`,
		`$dbh->prepare("SELECT * FROM t WHERE id = " . $uid);`,
	}, "\n")
	pres := AnalyzeCodeGuard(".pl", pl)
	if !pres.Handled || !cgHasRuleAt(pres, "CG-EXEC-001", 1) || !cgHasRuleAt(pres, "CG-EXEC-001", 2) ||
		!cgHasRuleAt(pres, "CG-PATH-001", 3) || !cgHasRuleAt(pres, "CG-SQL-001", 4) {
		t.Fatalf("perl extra forms findings = %+v", pres.Findings)
	}
}

func TestAnalyzeCodeGuardWave35RecallAndPrecision(t *testing.T) {
	lines := func(l ...string) string { return strings.Join(l, "\n") }

	t.Run("python-marshal-deser", func(t *testing.T) {
		unsafe := lines(
			`import marshal`,
			`import marshal as m`,
			`from marshal import loads as ml`,
			`from marshal import load`,
			`marshal.load(fp)`,
			`marshal.loads(buf)`,
			`m.loads(buf)`,
			`ml(buf)`,
			`load(fp)`,
			`marshal.dumps(obj)`,
		)
		res := AnalyzeCodeGuard(".py", unsafe)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, ln := range []int{5, 6, 7, 8, 9} {
			if !cgHasRuleAt(res, "CG-DESER-001", ln) {
				t.Errorf("missing CG-DESER-001 at line %d: %+v", ln, res.Findings)
			}
		}
		if cgHasRuleAt(res, "CG-DESER-001", 10) {
			t.Errorf("marshal.dumps should not trigger CG-DESER-001: %+v", res.Findings)
		}
	})

	t.Run("python-1hop-sql", func(t *testing.T) {
		unsafe := lines(
			`def run(cursor, db, org, uid, rows):`,
			`    q1 = f"SELECT * FROM users WHERE org = '{org}'"`,
			`    cursor.execute(q1)`,
			`    q2 = "SELECT * FROM users WHERE org = " + org`,
			`    db.execute(q2)`,
			`    q3 = "UPDATE users SET org = %s WHERE id = 1" % org`,
			`    execute(q3)`,
			`    q4 = "DELETE FROM users WHERE id = {}".format(uid)`,
			`    cursor.executemany(q4, rows)`,
		)
		res := AnalyzeCodeGuard(".py", unsafe)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, ln := range []int{3, 5, 7, 9} {
			if !cgHasRuleAt(res, "CG-SQL-001", ln) {
				t.Errorf("missing 1-hop CG-SQL-001 at line %d: %+v", ln, res.Findings)
			}
		}

		safe := lines(
			`def safe(cursor, runner, uid, name):`,
			`    q = "SELECT * FROM t WHERE id = %s"`,
			`    cursor.execute(q, (uid,))`,
			`    q = f"SELECT * FROM t WHERE id = {uid}"`,
			`    q = "SELECT * FROM t WHERE id = %s"`,
			`    cursor.execute(q, (uid,))`,
			`    msg = f"hello {name}"`,
			`    runner.execute(msg)`,
		)
		sres := AnalyzeCodeGuard(".py", safe)
		if !sres.Handled || cgHasRule(sres, "CG-SQL-001") {
			t.Fatalf("safe/overwritten/non-SQL 1-hop fired CG-SQL-001: %+v", sres.Findings)
		}
	})

	t.Run("python-safe-yaml-aliases-and-subclasses", func(t *testing.T) {
		safe := lines(
			`import yaml`,
			`_L1 = yaml.CSafeLoader`,
			`_L2 = yaml.SafeLoader`,
			`_L3 = getattr(yaml, "CSafeLoader", yaml.SafeLoader)`,
			`class _Mixin:`,
			`    pass`,
			`class _StrictLoader(_Mixin, yaml.SafeLoader):`,
			`    pass`,
			`class _SubLoader(_StrictLoader):`,
			`    pass`,
			`class _AliasSub(_L3):`,
			`    pass`,
			`_LIBYAML = getattr(yaml, "CSafeLoader", None)`,
			`if _LIBYAML is not None:`,
			`    class _CLoader(_Mixin, _LIBYAML):`,
			`        pass`,
			`    _ACTIVE: type = _CLoader`,
			`else:`,
			`    _ACTIVE = _SubLoader`,
			`yaml.load(d, Loader=_L1)`,
			`yaml.load(d, Loader=_L2)`,
			`yaml.load(d, Loader=_L3)`,
			`yaml.load(d, Loader=_StrictLoader)`,
			`yaml.load(d, Loader=_SubLoader)`,
			`yaml.load(d, Loader=_AliasSub)`,
			`yaml.load(d, Loader=_ACTIVE)`,
		)
		sres := AnalyzeCodeGuard(".py", safe)
		if !sres.Handled || cgHasRule(sres, "CG-DESER-001") {
			t.Fatalf("safe YAML aliases/subclasses fired CG-DESER-001: %+v", sres.Findings)
		}

		unsafe := lines(
			`import yaml`,
			`class _Bad1(yaml.Loader): pass`,
			`class _Bad2(yaml.FullLoader): pass`,
			`class _Bad3(yaml.UnsafeLoader): pass`,
			`class _BadMix(yaml.UnsafeLoader, yaml.SafeLoader): pass`,
			`_REBOUND = yaml.SafeLoader`,
			`_REBOUND = yaml.UnsafeLoader`,
			`yaml.load(d)`,
			`yaml.load(d, Loader=yaml.Loader)`,
			`yaml.load(d, Loader=yaml.FullLoader)`,
			`yaml.load(d, Loader=yaml.UnsafeLoader)`,
			`yaml.load(d, Loader=_Bad1)`,
			`yaml.load(d, Loader=_Bad2)`,
			`yaml.load(d, Loader=_Bad3)`,
			`yaml.load(d, Loader=_BadMix)`,
			`yaml.load(d, Loader=_REBOUND)`,
		)
		ures := AnalyzeCodeGuard(".py", unsafe)
		if !ures.Handled {
			t.Fatal("expected Handled=true")
		}
		for ln := 8; ln <= 16; ln++ {
			if !cgHasRuleAt(ures, "CG-DESER-001", ln) {
				t.Errorf("unsafe yaml.load missing CG-DESER-001 at line %d: %+v", ln, ures.Findings)
			}
		}
	})

	t.Run("python-path-validator-exemption", func(t *testing.T) {
		safe := lines(
			`def is_bad(p):`,
			`    if "../" in p or "..\\" in p:`,
			`        return True`,
			`    if p.startswith("../") or p.endswith("../"):`,
			`        return True`,
			`    if p.startswith(("./", "../", ".\\", "..\\")):`,
			`        return True`,
			`    if p == "../" or p != "..\\" or p not in {"/", "./", "../"}:`,
			`        return True`,
			`    return False`,
		)
		if res := AnalyzeCodeGuard(".py", safe); !res.Handled || cgHasRule(res, "CG-PATH-001") {
			t.Fatalf("validator checks fired CG-PATH-001: %+v", res.Findings)
		}

		unsafe := lines(
			`open("../etc/passwd")`,
			`open(os.path.join(base, "..", name))`,
			`Path("../secret").read_text()`,
			`if open("../../etc/passwd") == f: pass`,
		)
		ures := AnalyzeCodeGuard(".py", unsafe)
		for _, ln := range []int{1, 2, 3, 4} {
			if !cgHasRuleAt(ures, "CG-PATH-001", ln) {
				t.Errorf("real path traversal missing CG-PATH-001 at line %d: %+v", ln, ures.Findings)
			}
		}
	})

	t.Run("js-new-function-and-hasOwnProperty-exemption", func(t *testing.T) {
		unsafe := lines(
			`const f = new Function("a", body);`,
			`const g = Function("a", body);`,
			`const h = new globalThis.Function("return 1");`,
			`const k = window.Function("return 2");`,
		)
		ures := AnalyzeCodeGuard(".ts", unsafe)
		if !ures.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, ln := range []int{1, 2, 3, 4} {
			if !cgHasRuleAt(ures, "CG-EXEC-001", ln) {
				t.Errorf("Function constructor missing CG-EXEC-001 at line %d: %+v", ln, ures.Findings)
			}
		}

		safeType := lines(
			`type Callback = Function;`,
			`export function run(cb: Function): boolean {`,
			`  return Object.prototype.hasOwnProperty.call(cb, "name") && /^a/.exec("abc") !== null;`,
			`}`,
			`const re = /^foo/;`,
			`export const m = re.exec("foobar");`,
		)
		if sres := AnalyzeCodeGuard(".ts", safeType); !sres.Handled || cgHasRule(sres, "CG-EXEC-001") {
			t.Fatalf("read-only Object.prototype.hasOwnProperty or Function type fired CG-EXEC-001: %+v", sres.Findings)
		}

		for _, tc := range []struct{ name, code string }{
			{"mutate-hasOwnProperty", `Object.prototype.hasOwnProperty = evil; const re = /x/; re.exec(s);`},
			{"delete-hasOwnProperty", `delete Object.prototype.hasOwnProperty; const re = /x/; re.exec(s);`},
			{"shadow-Object", `function f(Object) { return Object.prototype.hasOwnProperty.call({}, "a"); } const re = /x/; re.exec(s);`},
			{"object-proto-exec", `Object.prototype.exec = cp.exec; const re = /x/; re.exec(s);`},
			{"regexp-proto", `const p = RegExp.prototype; const re = /x/; re.exec(s);`},
			{"string-proto", `const k = "prototype"; const re = /x/; re.exec(s);`},
			{"reflect-proto", `Reflect.get(RegExp, "prototype"); const re = /x/; re.exec(s);`},
		} {
			if r := AnalyzeCodeGuard(".js", tc.code); !r.Handled || !cgHasRule(r, "CG-EXEC-001") {
				t.Errorf("%s: expected CG-EXEC-001 kill-switch to fire, got %+v", tc.name, r.Findings)
			}
		}
	})

	t.Run("ruby-deser", func(t *testing.T) {
		safe := lines(
			`# Marshal.load(data) YAML.unsafe_load(data)`,
			`s = "Marshal.load(data) YAML.unsafe_load(data)"`,
			`YAML.safe_load(data)`,
		)
		if sres := AnalyzeCodeGuard(".rb", safe); !sres.Handled || cgHasRule(sres, "CG-DESER-001") {
			t.Fatalf("ruby safe yaml/comments/strings fired CG-DESER-001: %+v", sres.Findings)
		}

		unsafe := lines(
			`Marshal.load(data)`,
			`Marshal.restore(data)`,
			`YAML.unsafe_load(data)`,
			`::YAML.unsafe_load(data)`,
		)
		ures := AnalyzeCodeGuard(".rb", unsafe)
		if !ures.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, ln := range []int{1, 2, 3, 4} {
			if !cgHasRuleAt(ures, "CG-DESER-001", ln) {
				t.Errorf("ruby missing CG-DESER-001 at line %d: %+v", ln, ures.Findings)
			}
		}
	})

	t.Run("perl-crypto", func(t *testing.T) {
		safe := lines(
			`# Digest::MD5::md5_hex($x)`,
			`use Digest::SHA qw(sha256_hex);`,
			`my $h = sha256_hex($data);`,
			`my $s = Digest::SHA->new(256);`,
			`my $other = md5_hex($data);`, // not imported
		)
		if sres := AnalyzeCodeGuard(".pl", safe); !sres.Handled || cgHasRule(sres, "CG-CRYPTO-001") {
			t.Fatalf("perl safe crypto fired CG-CRYPTO-001: %+v", sres.Findings)
		}

		unsafe := lines(
			`use Digest::MD5 qw(md5_hex md5);`,
			`use Digest::SHA qw(sha1_hex sha1);`,
			`my $a = Digest::MD5::md5_hex($x);`,
			`my $b = Digest::MD5::md5($x);`,
			`my $c = Digest::MD5->new;`,
			`my $d = Digest::SHA::sha1_hex($x);`,
			`my $e = Digest::SHA::sha1($x);`,
			`my $f = md5_hex($x);`,
			`my $g = md5($x);`,
			`my $h = sha1_hex($x);`,
		)
		ures := AnalyzeCodeGuard(".pm", unsafe)
		if !ures.Handled {
			t.Fatal("expected Handled=true")
		}
		for ln := 3; ln <= 10; ln++ {
			if !cgHasRuleAt(ures, "CG-CRYPTO-001", ln) {
				t.Errorf("perl missing CG-CRYPTO-001 at line %d: %+v", ln, ures.Findings)
			}
		}
	})
}

func TestAnalyzeCodeGuardWave4Hardening(t *testing.T) {
	lines := func(l ...string) string { return strings.Join(l, "\n") }

	t.Run("python-bare-cr-and-pep263", func(t *testing.T) {
		res := AnalyzeCodeGuard(".py", "# comment\ros.system(cmd)\n")
		if !res.Handled || !cgHasRuleAt(res, "CG-EXEC-001", 2) {
			t.Fatalf("bare CR hid os.system: handled=%v findings=%+v", res.Handled, res.Findings)
		}
		rot13 := "# -*- coding: rot13 -*-\nbf.flfgrz(pzq)\n"
		if r := AnalyzeCodeGuard(".py", rot13); r.Handled {
			t.Fatalf("unsupported PEP-263 encoding should fail closed: %+v", r)
		}
		latin1 := "# -*- coding: latin-1 -*-\n# caf\xe9\nos.system(cmd)\n"
		if r := AnalyzeCodeGuard(".py", latin1); !r.Handled || !cgHasRuleAt(r, "CG-EXEC-001", 3) {
			t.Fatalf("latin-1 PEP-263 failed: handled=%v findings=%+v", r.Handled, r.Findings)
		}
	})

	t.Run("python-dotted-chain-linear-dos-bound", func(t *testing.T) {
		chain := "a" + strings.Repeat(".b", 60000) + "()\n"
		start := time.Now()
		res := AnalyzeCodeGuard(".py", chain)
		elapsed := time.Since(start)
		if !res.Handled {
			t.Fatalf("expected Handled=true on long dotted chain")
		}
		t.Logf("120KB dotted chain took %s", elapsed)
		if !raceDetector && elapsed > time.Second { // plain build ~136ms; -race -coverprofile is 15-40x slower on CI
			t.Errorf("120KB dotted chain took %s, want < 1s", elapsed)
		}
	})

	t.Run("python-bypass-proof-calls-refs-and-sinks", func(t *testing.T) {
		unsafe := lines(
			`__import__('os').system(cmd)`,
			`importlib.import_module('os').system(cmd)`,
			`sys.modules['os'].system(cmd)`,
			`self.os.system(cmd)`,
			`def _u():`,
			`    import json as os`,
			`    import json as pickle`,
			`    eval = print`,
			`os.system(cmd)`,
			`eval(user_input)`,
			`pickle.loads(blob)`,
			`Thread(target=os.system, args=(cmd,))`,
			`map(pickle.loads, blobs)`,
			`hmac.new(k, m, hashlib.sha1)`,
			`subprocess.getoutput(cmd)`,
			`subprocess.getstatusoutput(cmd)`,
			`asyncio.create_subprocess_shell(cmd)`,
			`pickle.Unpickler(fp).load()`,
			`_pickle.Unpickler(fp).load()`,
			`cPickle.Unpickler(fp).load()`,
		)
		res := AnalyzeCodeGuard(".py", unsafe)
		if !res.Handled {
			t.Fatal("expected Handled=true")
		}
		for _, want := range []struct {
			rule string
			line int
		}{
			{"CG-EXEC-001", 1},
			{"CG-EXEC-001", 2},
			{"CG-EXEC-001", 3},
			{"CG-EXEC-001", 4},
			{"CG-EXEC-001", 9},
			{"CG-EXEC-001", 10},
			{"CG-DESER-001", 11},
			{"CG-EXEC-001", 12},
			{"CG-DESER-001", 13},
			{"CG-CRYPTO-001", 14},
			{"CG-EXEC-001", 15},
			{"CG-EXEC-001", 16},
			{"CG-EXEC-001", 17},
			{"CG-DESER-001", 18},
			{"CG-DESER-001", 19},
			{"CG-DESER-001", 20},
		} {
			if !cgHasRuleAt(res, want.rule, want.line) {
				t.Errorf("missing %s at line %d: %+v", want.rule, want.line, res.Findings)
			}
		}

		safe := lines(
			`import platform`,
			`import platform as plat`,
			`from platform import system`,
			`model.eval()`,
			`platform.system()`,
			`plat.system()`,
			`system()`,
			`hashlib.md5(data, usedforsecurity=False)`,
		)
		if sres := AnalyzeCodeGuard(".py", safe); !sres.Handled || len(sres.Findings) != 0 {
			t.Fatalf("safe python patterns fired: handled=%v findings=%+v", sres.Handled, sres.Findings)
		}
	})

	t.Run("js-regexp-tamper-global-eval-and-sinks", func(t *testing.T) {
		for _, tc := range []struct{ name, code string }{
			{"shorthand-exec", `const re = /x/; Object.assign(re, {exec}); re.exec(cmd);`},
			{"pair-exec", `const re = /x/; Object.assign(re, {exec: fn}); re.exec(cmd);`},
			{"pair-string-exec", `const re = /x/; Object.assign(re, {"exec": fn}); re.exec(cmd);`},
			{"method-def-exec", `const re = /x/; const o = {exec(){}}; re.exec(cmd);`},
			{"computed-assign-exec", `const re = /x/; r['ex'+'ec'] = fn; re.exec(cmd);`},
			{"reflect-computed-assign", `const re = /x/; Reflect['getProto'+'typeOf'](/x/)['ex'+'ec'] = fn; re.exec(cmd);`},
			{"self-eval", `self.eval(code);`},
			{"top-eval", `top.eval(code);`},
			{"parent-Function", `parent.Function(code)();`},
			{"frames-eval", `frames.eval(code);`},
			{"this-eval", `this.eval(code);`},
			{"new-this-Function", `new this.Function(code);`},
			{"globalThis-subscript-eval", `globalThis['eval'](code);`},
			{"spawn-shell-true", `const cp = require('child_process'); cp.spawn(cmd, ['-c', x], {shell: true});`},
			{"spawnSync-shell-true", `import { spawnSync as ss } from 'node:child_process'; ss(cmd, {shell: true});`},
			{"spawn-alias-shell-true", `const sp = require('child_process').spawn; sp(cmd, {shell: true});`},
			{"dynamic-import-cp", `const cp = await import('child_process');`},
			{"dynamic-import-node-cp", `const cp = await import('node:child_process');`},
		} {
			if r := AnalyzeCodeGuard(".js", tc.code); !r.Handled || !cgHasRule(r, "CG-EXEC-001") {
				t.Errorf("%s: expected CG-EXEC-001, got handled=%v findings=%+v", tc.name, r.Handled, r.Findings)
			}
		}

		safe := lines(
			`import { spawn, spawnSync } from 'node:child_process';`,
			`spawn('ls', ['-la']);`,
			`spawnSync('ls', ['-la'], { shell: false });`,
			`const re = /^ok$/;`,
			`const arr = [];`,
			`arr[i] = 1;`,
			`arr[i + 1] = 2;`,
			`const m = re.exec(s);`,
		)
		for _, ext := range []string{".js", ".ts", ".mts", ".cts"} {
			if sres := AnalyzeCodeGuard(ext, safe); !sres.Handled || len(sres.Findings) != 0 {
				t.Errorf("%s safe JS/TS fired: handled=%v findings=%+v", ext, sres.Handled, sres.Findings)
			}
		}
		for _, ext := range []string{".mts", ".cts"} {
			if r := AnalyzeCodeGuard(ext, "eval(x);\n"); !r.Handled || !cgHasRuleAt(r, "CG-EXEC-001", 1) {
				t.Errorf("%s eval did not fire: %+v", ext, r)
			}
		}
	})

	t.Run("ruby-block-eval-precision", func(t *testing.T) {
		safe := lines(
			`User.class_eval do`,
			`  def greet; "hi"; end`,
			`end`,
			`M.module_eval { def helper; 1; end }`,
			`obj.instance_eval(&blk)`,
		)
		if sres := AnalyzeCodeGuard(".rb", safe); !sres.Handled || cgHasRule(sres, "CG-EXEC-001") {
			t.Fatalf("ruby block *_eval fired CG-EXEC-001: %+v", sres.Findings)
		}

		unsafe := lines(
			`User.class_eval("def bad; end")`,
			`M.module_eval(user_code)`,
			`obj.instance_eval(src)`,
		)
		ures := AnalyzeCodeGuard(".rb", unsafe)
		for _, ln := range []int{1, 2, 3} {
			if !cgHasRuleAt(ures, "CG-EXEC-001", ln) {
				t.Errorf("ruby string *_eval missing CG-EXEC-001 at line %d: %+v", ln, ures.Findings)
			}
		}
	})
}
