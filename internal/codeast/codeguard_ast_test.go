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
