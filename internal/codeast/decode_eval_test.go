// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func b64Std(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func b64UTF16LE(s string) string {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		buf[2*i] = byte(u)
		buf[2*i+1] = byte(u >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func hexEnc(s string) string {
	return hex.EncodeToString([]byte(s))
}

func hasOpMatch(ops []effects.CodeOp, pred func(effects.CodeOp) bool) bool {
	for _, op := range ops {
		if pred(op) {
			return true
		}
	}
	return false
}

func hasDynMatch(dyn []effects.DynamicUse, kind effects.DynamicKind, prim string) bool {
	for _, d := range dyn {
		if d.Kind == kind && (prim == "" || d.Primitive == prim) {
			return true
		}
	}
	return false
}

func TestDecodeLiteralHelpers(t *testing.T) {
	t.Run("base64_variants", func(t *testing.T) {
		msg := "import os; os.system('id') + ?/>"
		cases := []struct {
			name string
			in   string
		}{
			{"std", base64.StdEncoding.EncodeToString([]byte(msg))},
			{"raw_std", base64.RawStdEncoding.EncodeToString([]byte(msg))},
			{"url", base64.URLEncoding.EncodeToString([]byte(msg))},
			{"raw_url", base64.RawURLEncoding.EncodeToString([]byte(msg))},
			{"with_whitespace", "  " + base64.StdEncoding.EncodeToString([]byte(msg))[:10] + "\n\t " + base64.StdEncoding.EncodeToString([]byte(msg))[10:] + "\r\n"},
		}
		for _, tc := range cases {
			got, ok := decodeBase64Literal(tc.in)
			if !ok || got != msg {
				t.Errorf("%s: got (%q, %v), want (%q, true)", tc.name, got, ok, msg)
			}
		}
	})

	t.Run("base64_rejects_invalid_and_preflight", func(t *testing.T) {
		bad := []string{
			"",
			"   \t\n ",
			"not!valid!base64!!!",
			base64.StdEncoding.EncodeToString([]byte("a\x00b")),         // NUL
			base64.StdEncoding.EncodeToString([]byte("a\u202eb")),       // bidi RLO
			base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd}), // invalid UTF-8
			base64.StdEncoding.EncodeToString(make([]byte, MaxBodyBytes+1)),
		}
		for _, in := range bad {
			if got, ok := decodeBase64Literal(in); ok {
				t.Errorf("decodeBase64Literal unexpectedly accepted len=%d -> %q", len(in), got)
			}
		}
	})

	t.Run("utf16le_base64", func(t *testing.T) {
		msg := "Get-Content /etc/passwd"
		got, ok := decodeUTF16LEBase64Literal(b64UTF16LE(msg))
		if !ok || got != msg {
			t.Fatalf("got (%q, %v), want (%q, true)", got, ok, msg)
		}
		// Rejects odd byte count, NUL, bidi, lone surrogate, oversized.
		if _, ok := decodeUTF16LEBase64Literal(base64.StdEncoding.EncodeToString([]byte{0x41})); ok {
			t.Error("expected odd byte length to fail")
		}
		if _, ok := decodeUTF16LEBase64Literal(b64UTF16LE("a\x00b")); ok {
			t.Error("expected NUL to fail preflight")
		}
		if _, ok := decodeUTF16LEBase64Literal(b64UTF16LE("a\u202eb")); ok {
			t.Error("expected bidi to fail preflight")
		}
		// Lone high surrogate 0xD800
		if _, ok := decodeUTF16LEBase64Literal(base64.StdEncoding.EncodeToString([]byte{0x00, 0xD8})); ok {
			t.Error("expected lone surrogate to fail")
		}
	})

	t.Run("hex", func(t *testing.T) {
		msg := "system('id')"
		for _, in := range []string{
			hexEnc(msg),
			"0x" + hexEnc(msg),
			"0X" + strings.ToUpper(hexEnc(msg)),
			hexEnc(msg)[:6] + " \n\t " + hexEnc(msg)[6:],
		} {
			got, ok := decodeHexLiteral(in)
			if !ok || got != msg {
				t.Errorf("decodeHexLiteral(%q) = (%q, %v), want (%q, true)", in, got, ok, msg)
			}
		}
		for _, bad := range []string{
			"",
			"0x",
			"abc",
			"zzzz",
			hex.EncodeToString([]byte("a\x00b")),
			hex.EncodeToString([]byte("a\u202eb")),
			hex.EncodeToString([]byte{0xff, 0xfe}),
			strings.Repeat("41", MaxBodyBytes+1),
		} {
			if got, ok := decodeHexLiteral(bad); ok {
				t.Errorf("decodeHexLiteral unexpectedly accepted len=%d -> %q", len(bad), got)
			}
		}
	})
}

func TestDecodedEvalPassAllLanguages(t *testing.T) {
	t.Run("python_b64_hex_codecs_and_compile", func(t *testing.T) {
		inner := `import os; os.system("whoami")`
		b64 := b64Std(inner)
		hx := hexEnc(inner)
		cases := []struct {
			name string
			code string
			prim string
		}{
			{"b64decode", "import base64\nexec(base64.b64decode('" + b64 + "').decode())", "exec"},
			{"bare_b64decode", "from base64 import b64decode\neval(b64decode('" + b64 + "').decode('utf-8'))", "eval"},
			{"urlsafe_b64decode", "from base64 import urlsafe_b64decode\nexec(urlsafe_b64decode('" + base64.URLEncoding.EncodeToString([]byte(inner)) + "'))", "exec"},
			{"bytes_fromhex", "exec(bytes.fromhex('" + hx + "').decode())", "exec"},
			{"codecs_hex", "import codecs\nexec(codecs.decode('" + hx + "', 'hex').decode())", "exec"},
			{"codecs_b64", "import codecs\nexec(codecs.decode('" + b64 + "', 'base64'))", "exec"},
			{"compile_b64", "import base64\ncompile(base64.b64decode('" + b64 + "'), '<str>', 'exec')", "compile"},
			{"exec_compile_b64_no_dup", "import base64\nexec(compile(base64.b64decode('" + b64 + "'), '<str>', 'exec'))", "exec"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := Read(effects.CodeSource{Program: "python3", Code: tc.code})
				if !r.Complete {
					t.Fatalf("not complete: %+v", r)
				}
				if !hasDynMatch(r.Dynamic, effects.DynamicEval, tc.prim) {
					t.Errorf("missing DynamicEval %q: %+v", tc.prim, r.Dynamic)
				}
				shellCount := 0
				for _, op := range r.Ops {
					if op.Kind == effects.CodeOpShell && op.Shell == "whoami" {
						shellCount++
					}
				}
				if shellCount != 1 {
					t.Errorf("expected exactly 1 shell whoami op, got %d in %+v", shellCount, r.Ops)
				}
			})
		}

		// Conditional propagation: if cond -> op.Cond must be true.
		rCond := Read(effects.CodeSource{Program: "python3", Code: "import base64\nif flag:\n    exec(base64.b64decode('" + b64 + "'))"})
		if !rCond.Complete || !hasOpMatch(rCond.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "whoami" && o.Cond }) {
			t.Errorf("expected Cond=true on inner op: %+v", rCond)
		}

		// Bounded 1-hop recursion: double-nested decoded exec MUST stop at depth 1.
		hop2 := "import base64\nexec(base64.b64decode('" + b64 + "'))"
		hop1 := "import base64\nexec(base64.b64decode('" + b64Std(hop2) + "'))"
		rHop := Read(effects.CodeSource{Program: "python3", Code: hop1})
		if !rHop.Complete || !hasDynMatch(rHop.Dynamic, effects.DynamicEval, "exec") {
			t.Fatalf("nested hop: %+v", rHop)
		}
		if hasOpMatch(rHop.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "whoami" }) {
			t.Errorf("2nd decoded hop MUST NOT recurse into 3rd pass: %+v", rHop.Ops)
		}
	})

	t.Run("js_atob_and_buffer_from", func(t *testing.T) {
		inner := `require('child_process').execSync('id')`
		b64 := b64Std(inner)
		b64u := base64.RawURLEncoding.EncodeToString([]byte(inner))
		hx := hexEnc(inner)
		cases := []struct {
			name string
			lang string
			code string
			prim string
		}{
			{"eval_atob", "node", `eval(atob("` + b64 + `"))`, "eval"},
			{"eval_buffer_b64", "node", `eval(Buffer.from("` + b64 + `", "base64").toString("utf8"))`, "eval"},
			{"eval_buffer_b64url", "node", `eval(Buffer.from("` + b64u + `", "base64url").toString())`, "eval"},
			{"eval_buffer_hex", "node", `eval(Buffer.from("` + hx + `", "hex").toString())`, "eval"},
			{"new_function_atob", "node", `new Function(atob("` + b64 + `"))()`, "new_function"},
			{"function_buffer_var", "ts", `const s = Buffer.from("` + b64 + `", "base64").toString(); Function(s)()`, "new_function"},
			{"tsx_atob", "tsx", `const p = atob("` + b64 + `"); eval(p);`, "eval"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := Read(effects.CodeSource{Program: tc.lang, Code: tc.code})
				if !r.Complete {
					t.Fatalf("not complete: %+v", r)
				}
				if !hasDynMatch(r.Dynamic, effects.DynamicEval, tc.prim) {
					t.Errorf("missing DynamicEval %q: %+v", tc.prim, r.Dynamic)
				}
				if !hasOpMatch(r.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id" }) {
					t.Errorf("missing inner shell id op: %+v", r.Ops)
				}
			})
		}

		// Bounded 1-hop recursion in JS
		hop2 := `eval(atob("` + b64 + `"))`
		hop1 := `eval(atob("` + b64Std(hop2) + `"))`
		rHop := Read(effects.CodeSource{Program: "node", Code: hop1})
		if !rHop.Complete || !hasDynMatch(rHop.Dynamic, effects.DynamicEval, "eval") {
			t.Fatalf("nested js hop: %+v", rHop)
		}
		if hasOpMatch(rHop.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id" }) {
			t.Errorf("JS 2nd decoded hop MUST NOT recurse: %+v", rHop.Ops)
		}
	})

	t.Run("ruby_base64_and_unpack", func(t *testing.T) {
		inner := `system("id")`
		b64 := b64Std(inner)
		hx := hexEnc(inner)
		cases := []struct {
			name string
			code string
			prim string
		}{
			{"decode64", `require "base64"; eval(Base64.decode64("` + b64 + `"))`, "eval"},
			{"strict_decode64", `eval(Base64.strict_decode64("` + b64 + `"))`, "eval"},
			{"urlsafe_decode64", `eval(Base64.urlsafe_decode64("` + base64.URLEncoding.EncodeToString([]byte(inner)) + `"))`, "eval"},
			{"unpack1_m", `eval("` + b64 + `".unpack1("m"))`, "eval"},
			{"unpack1_m0", `obj.instance_eval("` + b64 + `".unpack1("m0"))`, "instance_eval"},
			{"unpack1_hex", `Foo.class_eval("` + hx + `".unpack1("H*"))`, "class_eval"},
			{"unpack_arr_0", `Foo.module_eval("` + b64 + `".unpack("m")[0])`, "module_eval"},
			{"var_holding_decoded", `code = Base64.decode64("` + b64 + `"); eval(code)`, "eval"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := Read(effects.CodeSource{Program: "ruby", Code: tc.code})
				if !r.Complete {
					t.Fatalf("not complete: %+v", r)
				}
				if !hasDynMatch(r.Dynamic, effects.DynamicEval, tc.prim) {
					t.Errorf("missing DynamicEval %q: %+v", tc.prim, r.Dynamic)
				}
				if !hasOpMatch(r.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id" }) {
					t.Errorf("missing inner shell id op: %+v", r.Ops)
				}
			})
		}

		// Bounded 1-hop recursion in Ruby
		hop2 := `eval(Base64.decode64("` + b64 + `"))`
		hop1 := `eval(Base64.decode64("` + b64Std(hop2) + `"))`
		rHop := Read(effects.CodeSource{Program: "ruby", Code: hop1})
		if !rHop.Complete || !hasDynMatch(rHop.Dynamic, effects.DynamicEval, "eval") {
			t.Fatalf("nested ruby hop: %+v", rHop)
		}
		if hasOpMatch(rHop.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id" }) {
			t.Errorf("Ruby 2nd decoded hop MUST NOT recurse: %+v", rHop.Ops)
		}
	})

	t.Run("perl_decode_base64_and_pack_hex", func(t *testing.T) {
		inner := `system("id -u");`
		b64 := b64Std(inner)
		hx := hexEnc(inner)
		cases := []struct {
			name string
			code string
		}{
			{"decode_base64", `use MIME::Base64; eval(decode_base64("` + b64 + `"));`},
			{"fq_decode_base64", `use MIME::Base64; eval MIME::Base64::decode_base64("` + b64 + `");`},
			{"pack_hex", `eval(pack("H*", "` + hx + `"));`},
			{"var_decoded", `use MIME::Base64; my $c = decode_base64("` + b64 + `"); eval($c);`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := Read(effects.CodeSource{Program: "perl", Code: tc.code})
				if !r.Complete {
					t.Fatalf("not complete: %+v", r)
				}
				if !hasDynMatch(r.Dynamic, effects.DynamicEval, "eval") {
					t.Errorf("missing DynamicEval eval: %+v", r.Dynamic)
				}
				if !hasOpMatch(r.Ops, func(o effects.CodeOp) bool {
					return o.Kind == effects.CodeOpExec && slices.Equal(o.Argv, []string{"id", "-u"})
				}) {
					t.Errorf("missing inner exec [id -u] op: %+v", r.Ops)
				}
			})
		}

		// Bounded 1-hop recursion in Perl
		hop2 := `use MIME::Base64; eval(decode_base64("` + b64 + `"));`
		hop1 := `use MIME::Base64; eval(decode_base64("` + b64Std(hop2) + `"));`
		rHop := Read(effects.CodeSource{Program: "perl", Code: hop1})
		if !rHop.Complete || !hasDynMatch(rHop.Dynamic, effects.DynamicEval, "eval") {
			t.Fatalf("nested perl hop: %+v", rHop)
		}
		if hasOpMatch(rHop.Ops, func(o effects.CodeOp) bool {
			return o.Kind == effects.CodeOpExec && slices.Equal(o.Argv, []string{"id", "-u"})
		}) {
			t.Errorf("Perl 2nd decoded hop MUST NOT recurse: %+v", rHop.Ops)
		}
	})

	t.Run("powershell_encoding_getstring_iex_and_scriptblock", func(t *testing.T) {
		inner := `Get-Content /etc/passwd`
		b64 := b64Std(inner)
		b64u := b64UTF16LE(inner)
		cases := []struct {
			name string
			code string
			prim string
		}{
			{"iex_utf8", `iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + b64 + `')))`, "iex"},
			{"invoke_expr_ascii", `Invoke-Expression ([System.Text.Encoding]::ASCII.GetString([System.Convert]::FromBase64String('` + b64 + `')))`, "iex"},
			{"piped_default", `[Text.Encoding]::Default.GetString([Convert]::FromBase64String('` + b64 + `')) | iex`, "iex"},
			{"unicode_utf16le", `iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('` + b64u + `')))`, "iex"},
			{"var_bytes_unicode", `$b = [Convert]::FromBase64String('` + b64u + `'); $c = [Text.Encoding]::Unicode.GetString($b); Invoke-Expression $c`, "iex"},
			{"scriptblock_create", `[ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + b64 + `')))`, "scriptblock_create"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := Read(effects.CodeSource{Program: "pwsh", Code: tc.code})
				if !r.Complete {
					t.Fatalf("not complete: %+v", r)
				}
				if !hasDynMatch(r.Dynamic, effects.DynamicEval, tc.prim) {
					t.Errorf("missing DynamicEval %q: %+v", tc.prim, r.Dynamic)
				}
				if !hasOpMatch(r.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpFileRead && o.Path == "/etc/passwd" }) {
					t.Errorf("missing inner file_read /etc/passwd: %+v", r.Ops)
				}
			})
		}

		// Bounded 1-hop recursion in PowerShell
		hop2 := `iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + b64 + `')))`
		hop1 := `iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + b64Std(hop2) + `')))`
		rHop := Read(effects.CodeSource{Program: "pwsh", Code: hop1})
		if !rHop.Complete || !hasDynMatch(rHop.Dynamic, effects.DynamicEval, "iex") {
			t.Fatalf("nested pwsh hop: %+v", rHop)
		}
		if hasOpMatch(rHop.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpFileRead && o.Path == "/etc/passwd" }) {
			t.Errorf("PowerShell 2nd decoded hop MUST NOT recurse: %+v", rHop.Ops)
		}
	})
}

func TestLiteralFileWriteDataAllLanguages(t *testing.T) {
	cases := []struct {
		name     string
		program  string
		code     string
		wantKind effects.CodeOpKind
		wantPath string
		wantData string
	}{
		// Python
		{"py_open_w_write", "python3", `open("/tmp/a.py", "w").write("print(1)\n")`, effects.CodeOpFileWrite, "/tmp/a.py", "print(1)\n"},
		{"py_open_a_write", "python3", `open("/tmp/a.log", "a").write("entry\n")`, effects.CodeOpFileAppend, "/tmp/a.log", "entry\n"},
		{"py_open_x_write", "python3", `open("/tmp/new.sh", "x").write("#!/bin/sh\n")`, effects.CodeOpFileWrite, "/tmp/new.sh", "#!/bin/sh\n"},
		{"py_open_wplus_write", "python3", `open("/tmp/rw.txt", "w+").write("rwdata")`, effects.CodeOpFileWrite, "/tmp/rw.txt", "rwdata"},
		{"py_with_open_write", "python3", "with open('/tmp/b.py', 'w') as f:\n    f.write('import os\\n')\n", effects.CodeOpFileWrite, "/tmp/b.py", "import os\n"},
		{"py_path_write_text", "python3", "from pathlib import Path\nPath('/tmp/c.txt').write_text('hello text')", effects.CodeOpFileWrite, "/tmp/c.txt", "hello text"},
		{"py_path_write_bytes", "python3", "from pathlib import Path\nPath('/tmp/d.bin').write_bytes(b'rawbytes')", effects.CodeOpFileWrite, "/tmp/d.bin", "rawbytes"},
		{"py_non_literal_write", "python3", "open('/tmp/u.txt', 'w').write(unknown_var)", effects.CodeOpFileWrite, "/tmp/u.txt", ""},

		// JS/TS/TSX
		{"js_writeFileSync", "node", `const fs = require('fs'); fs.writeFileSync('/tmp/j1.js', 'console.log(1)')`, effects.CodeOpFileWrite, "/tmp/j1.js", "console.log(1)"},
		{"js_writeFile", "node", `const fs = require('fs'); fs.writeFile('/tmp/j2.js', 'hello', () => {})`, effects.CodeOpFileWrite, "/tmp/j2.js", "hello"},
		{"js_appendFileSync", "node", `const fs = require('fs'); fs.appendFileSync('/tmp/j3.log', 'line\n')`, effects.CodeOpFileAppend, "/tmp/j3.log", "line\n"},
		{"js_appendFile", "node", `const fs = require('fs'); fs.appendFile('/tmp/j4.log', 'tail', () => {})`, effects.CodeOpFileAppend, "/tmp/j4.log", "tail"},
		{"js_promises_writeFile", "node", `const fs = require('fs'); fs.promises.writeFile('/tmp/j5.txt', 'async data')`, effects.CodeOpFileWrite, "/tmp/j5.txt", "async data"},
		{"bun_write", "bun", `await Bun.write('/tmp/bun.txt', 'bun payload')`, effects.CodeOpFileWrite, "/tmp/bun.txt", "bun payload"},
		{"deno_writeTextFileSync", "deno", `Deno.writeTextFileSync('/tmp/d1.txt', 'deno sync')`, effects.CodeOpFileWrite, "/tmp/d1.txt", "deno sync"},
		{"deno_writeTextFile", "deno", `await Deno.writeTextFile('/tmp/d2.txt', 'deno async')`, effects.CodeOpFileWrite, "/tmp/d2.txt", "deno async"},
		{"js_non_literal_write", "node", `const fs = require('fs'); fs.writeFileSync('/tmp/ju.txt', dynamicData)`, effects.CodeOpFileWrite, "/tmp/ju.txt", ""},

		// Ruby
		{"rb_file_write", "ruby", `File.write("/tmp/r1.rb", "puts 1")`, effects.CodeOpFileWrite, "/tmp/r1.rb", "puts 1"},
		{"rb_io_write", "ruby", `IO.write("/tmp/r2.rb", "io body")`, effects.CodeOpFileWrite, "/tmp/r2.rb", "io body"},
		{"rb_file_binwrite", "ruby", `File.binwrite("/tmp/r3.bin", "bin body")`, effects.CodeOpFileWrite, "/tmp/r3.bin", "bin body"},

		// Perl
		{"pl_3arg_open_print", "perl", `open(my $fh, '>', '/tmp/p1.txt'); print $fh "perl body";`, effects.CodeOpFileWrite, "/tmp/p1.txt", "perl body"},
		{"pl_3arg_append_print", "perl", `open(my $fh, '>>', '/tmp/p2.log'); print $fh "line1\n";`, effects.CodeOpFileAppend, "/tmp/p2.log", "line1\n"},
		{"pl_2arg_open_braced_print", "perl", `open(my $fh, '>/tmp/p3.txt'); print { $fh } "braced";`, effects.CodeOpFileWrite, "/tmp/p3.txt", "braced"},

		// PowerShell
		{"ps_set_content_value", "pwsh", `Set-Content -Path '/tmp/ps1.txt' -Value 'sc payload'`, effects.CodeOpFileWrite, "/tmp/ps1.txt", "sc payload"},
		{"ps_add_content_pos", "pwsh", `Add-Content '/tmp/ps2.log' 'ac line'`, effects.CodeOpFileAppend, "/tmp/ps2.log", "ac line"},
		{"ps_out_file_pipe", "pwsh", `'piped text' | Out-File '/tmp/ps3.txt'`, effects.CodeOpFileWrite, "/tmp/ps3.txt", "piped text"},
		{"ps_herestring_set_content", "pwsh", "@'\nline1\nline2\n'@ | Set-Content '/tmp/ps4.txt'", effects.CodeOpFileWrite, "/tmp/ps4.txt", "line1\nline2"},
		{"ps_io_writealltext", "pwsh", `[IO.File]::WriteAllText('/tmp/ps5.txt', 'dotnet write')`, effects.CodeOpFileWrite, "/tmp/ps5.txt", "dotnet write"},
		{"ps_io_appendalltext", "pwsh", `[IO.File]::AppendAllText('/tmp/ps6.log', 'dotnet append')`, effects.CodeOpFileAppend, "/tmp/ps6.log", "dotnet append"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Read(effects.CodeSource{Program: tc.program, Code: tc.code})
			if !r.Complete {
				t.Fatalf("not complete: %+v", r)
			}
			found := false
			for _, op := range r.Ops {
				if op.Kind == tc.wantKind && op.Path == tc.wantPath {
					found = true
					if op.Data != tc.wantData {
						t.Errorf("op.Data = %q, want %q (op=%+v)", op.Data, tc.wantData, op)
					}
				}
			}
			if !found {
				t.Errorf("expected op (%s, %s) not found in %+v", tc.wantKind, tc.wantPath, r.Ops)
			}
		})
	}
}

func TestDecodedEvalMalformedAndConditional(t *testing.T) {
	// Malformed decoded body must NOT poison outer Complete and MUST keep outer DynamicEval.
	badB64 := b64Std("def (((( broken syntax")
	for _, tc := range []struct {
		program string
		code    string
		prim    string
	}{
		{"python3", "import base64\nexec(base64.b64decode('" + badB64 + "'))", "exec"},
		{"node", `eval(atob("` + badB64 + `"))`, "eval"},
		{"ruby", `eval(Base64.decode64("` + badB64 + `"))`, "eval"},
		{"perl", `use MIME::Base64; eval(decode_base64("` + badB64 + `"));`, "eval"},
		{"pwsh", `iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + b64Std("if (") + `')))`, "iex"},
	} {
		r := Read(effects.CodeSource{Program: tc.program, Code: tc.code})
		if !r.Complete {
			t.Errorf("%s malformed decoded body made outer incomplete: %+v", tc.program, r)
		}
		if !hasDynMatch(r.Dynamic, effects.DynamicEval, tc.prim) {
			t.Errorf("%s missing outer DynamicEval %q: %+v", tc.program, tc.prim, r.Dynamic)
		}
		if len(r.Ops) != 0 {
			t.Errorf("%s expected 0 ops on malformed decoded body, got %+v", tc.program, r.Ops)
		}
	}

	// Conditional propagation on JS / Ruby / Perl / PowerShell
	if r := Read(effects.CodeSource{Program: "node", Code: `if (flag) { eval(atob("` + b64Std(`require('child_process').execSync('id')`) + `")) }`}); !r.Complete ||
		!hasOpMatch(r.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id" && o.Cond }) {
		t.Errorf("JS conditional decoded eval: %+v", r)
	}
	if r := Read(effects.CodeSource{Program: "ruby", Code: `if flag; eval(Base64.decode64("` + b64Std(`system("id")`) + `")); end`}); !r.Complete ||
		!hasOpMatch(r.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id" && o.Cond }) {
		t.Errorf("Ruby conditional decoded eval: %+v", r)
	}
	if r := Read(effects.CodeSource{Program: "perl", Code: `use MIME::Base64; if ($flag) { eval(decode_base64("` + b64Std(`system("id | cat");`) + `")); }`}); !r.Complete ||
		!hasOpMatch(r.Ops, func(o effects.CodeOp) bool { return o.Kind == effects.CodeOpShell && o.Shell == "id | cat" && o.Cond }) {
		t.Errorf("Perl conditional decoded eval: %+v", r)
	}
	if r := Read(effects.CodeSource{Program: "pwsh", Code: `if ($flag) { iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + b64Std(`Get-Content /etc/passwd`) + `'))) }`}); !r.Complete ||
		!hasOpMatch(r.Ops, func(o effects.CodeOp) bool {
			return o.Kind == effects.CodeOpFileRead && o.Path == "/etc/passwd" && o.Cond
		}) {
		t.Errorf("PowerShell conditional decoded eval: %+v", r)
	}

	// sanitizeWriteData rejects empty, NUL, and > MaxBodyBytes.
	if sanitizeWriteData("") != "" || sanitizeWriteData("a\x00b") != "" || sanitizeWriteData(strings.Repeat("x", MaxBodyBytes+1)) != "" {
		t.Error("sanitizeWriteData failed boundary checks")
	}
}
