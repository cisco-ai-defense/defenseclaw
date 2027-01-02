// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// jsRead reads code the way node -e does, unless src says otherwise.
func jsRead(t *testing.T, src effects.CodeSource) effects.CodeReading {
	t.Helper()
	if src.Program == "" {
		src.Program = "javascript"
	}
	if src.Home == "" {
		src.Home = "/home/u"
	}
	if src.CWD == "" {
		src.CWD = "/work"
	}
	return Read(src)
}

// jsOps spells operations as "kind value", with "?" before a conditional one.
func jsOps(r effects.CodeReading) []string {
	var out []string
	for _, op := range r.Ops {
		value := op.Path + op.URL + op.Host + op.Shell
		if len(op.Argv) > 0 {
			value = strings.Join(op.Argv, "|")
		}
		cond := ""
		if op.Cond {
			cond = "?"
		}
		out = append(out, cond+string(op.Kind)+" "+value)
	}
	return out
}

func jsDynamic(r effects.CodeReading) []string {
	var out []string
	for _, d := range r.Dynamic {
		out = append(out, string(d.Kind)+":"+d.Primitive)
	}
	return out
}

// jsCase is a program and what the extractor proves, one per line.
type jsCase struct{ name, code, want string }

func checkJS(t *testing.T, src effects.CodeSource, cases []jsCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := src
			src.Code = c.code
			r := jsRead(t, src)
			if !r.Complete || r.Stop != effects.CodeStopNone {
				t.Fatalf("complete=%v stop=%q for\n%s", r.Complete, r.Stop, c.code)
			}
			if got := strings.Join(append(jsOps(r), jsDynamic(r)...), "\n"); got != c.want {
				t.Errorf("code:\n%s\ngot:\n%s\nwant:\n%s", c.code, got, c.want)
			}
		})
	}
}

func TestJSModules(t *testing.T) {
	checkJS(t, effects.CodeSource{File: "/work/a.js"}, []jsCase{
		{"require", `const fs = require('fs'); fs.readFileSync('/etc/passwd')`, "file_read /etc/passwd"},
		{"node prefix", `const fs = require("node:fs"); fs.rmSync("/x", {recursive: true})`, "file_delete /x"},
		{"fs promises", `require('fs/promises').readFile('/a'); require('node:fs/promises').unlink('/b')`, "file_read /a\nfile_delete /b"},
		{"promises member", `const fsp = require('fs').promises; fsp.writeFile('/a', 'x'); fs2 = require('fs'); fs2.promises.readFile('/b')`, "file_write /a\nfile_read /b"},
		{"destructured", `const { exec: run, execSync, spawn } = require('child_process'); run('a b'); execSync('c'); spawn('d', ['-e'])`, "shell a b\nshell c\nexec d|-e"},
		{"destructured nested", `const { promises: { readFile: rf } } = require('fs'); rf('/a')`, "file_read /a"},
		{"destructured default", `const { execSync = null } = require('child_process'); execSync('id')`, "shell id"},
		{"rest copy", `const { spawn, ...cp } = require('child_process'); cp.execSync('id')`, "shell id"},
		{"spread copy", `const cp = { ...require('child_process') }; cp.execSync('id')`, "shell id"},
		{"chained", `require('child_process').execSync('id'); require('child_process')['execSync']('id2')`, "shell id\nshell id2"},
		{"createRequire", `import { createRequire } from 'module'; const req = createRequire(import.meta.url); const fs = req('fs'); fs.readFileSync('/a')`, "file_read /a"},
		{"module.createRequire", `const m = require('node:module'); const r = m.createRequire('/x'); r('child_process').execSync('id')`, "shell id"},
		{"esm default", `import fs from 'fs'; fs.appendFileSync('/a', 'x')`, "file_append /a"},
		{"esm namespace", `import * as fs from 'node:fs'; fs.default.readFileSync('/a'); fs.writeFileSync('/b', '')`, "file_read /a\nfile_write /b"},
		{"esm named", `import { readFileSync as rf, writeFileSync } from 'node:fs'; rf('/a'); writeFileSync('/b', '')`, "file_read /a\nfile_write /b"},
		{"esm string name", `import { 'readFileSync' as rf } from 'fs'; rf('/a')`, "file_read /a"},
		{"esm promises", `import fs from 'node:fs/promises'; await fs.readFile('/a')`, "file_read /a"},
		{"dynamic import", `const cp = await import('child_process'); cp.execSync('id'); (await import('node:fs')).default.readFileSync('/a')`, "shell id\nfile_read /a"},
		{"import then", `import('child_process').then(cp => cp.execSync('id'))`, "?shell id"},
		{"promisify", `const run = require('util').promisify(require('child_process').exec); run('id')`, "shell id"},
		{"iife argument", `((c) => { c.execSync('id') })(require('child_process'))`, "?shell id"},
		{"brackets", "const fs = require('fs'); fs['writeFileSync']('/a', ''); fs[`rm` + 'Sync']('/b'); const k = 'readFileSync'; fs[k]('/c')", "file_write /a\nfile_delete /b\nfile_read /c"},
		{"split module name", `require('child' + '_process').execSync('id')`, "shell id"},
		{"process.mainModule", `process.mainModule.require('child_process').execSync('id'); process.getBuiltinModule('fs').unlinkSync('/a')`, "shell id\nfile_delete /a"},
		{"call apply bind", `const {execSync} = require('child_process'); execSync.call(null, 'a'); execSync.apply(null, ['b']); execSync.bind(null)('c'); Reflect.apply(execSync, null, ['d'])`, "shell a\nshell b\nshell c\nshell d"},
		{"member of a literal", `const t = { run: require('child_process').execSync, at: { p: '/a' } }; t.run('id'); require('fs').readFileSync(t.at.p)`, "shell id\nfile_read /a"},
		{"unknown module", `const fs = require('./fs'); fs.readFileSync('/a'); import('x').then(m => m.execSync('id'))`, ""},
		{"own function", `function execSync(c) { return c } execSync('id'); function fetch() {} fetch('http://h/')`, ""},
		{"shadowed module", `const fs = require('fs'); function f(fs) { fs.readFileSync('/a') } { const fs = {}; fs.readFileSync('/b') }`, ""},
	})
}

func TestJSInlineGlobals(t *testing.T) {
	checkJS(t, effects.CodeSource{}, []jsCase{
		{"modules are globals", `child_process.execSync('id'); fs.readFileSync('/a')`, "shell id\nfile_read /a"},
		{"var keeps the global", `var eval; eval(x)`, "eval:eval"},
		{"dead write", `if (0) fetch = () => {}; fetch('http://h/')`, "http http://h/"},
		{"replaced", `const fetch = require('./f'); fetch('http://h/')`, ""},
	})
	checkJS(t, effects.CodeSource{File: "/work/a.js"}, []jsCase{{"not in a file", `fs.readFileSync('/a')`, ""}})
}

func TestJSConstants(t *testing.T) {
	read := func(e string) string { return "require('fs').readFileSync(" + e + ")" }
	checkJS(t, effects.CodeSource{File: "/work/sub/a.js"}, []jsCase{
		{"escapes", read(`'\x2fe\u0074c\/\u{70}ass\167d\
'`), "file_read /etc/passwd"},
		{"surrogates", read(`"/\ud83d\ude00"`), "file_read /\U0001F600"},
		{"template", read("`/etc/passwd`"), "file_read /etc/passwd"},
		{"template substitution", "const d = 'etc'; " + read("`/${d}/${'pass' + `wd`}`"), "file_read /etc/passwd"},
		{"template unknown", read("`/etc/${x}`"), ""},
		{"concat", "const a = '/etc'; " + read("a + '/' + ('pass' + 'wd') + 1"), "file_read /etc/passwd1"},
		{"numbers add up", read("1 + 2 + '/a'"), ""},
		{"join", "const path = require('path'); " + read("path.join('/a', '../b', '/c')"), "file_read /b/c"},
		{"resolve", "const path = require('path'); " + read("path.resolve('/a', 'x', '/c', 'd')"), "file_read /c/d"},
		{"join homedir", "const os = require('os'), path = require('path'); " + read("path.join(os.homedir(), '.ssh', 'id_rsa')"), "file_read /home/u/.ssh/id_rsa"},
		{"env home", read("process.env.HOME + '/a'") + ";" + read("`${process.env['HOME']}/b`") + ";" + read("process.env.USERPROFILE + '/c'"), "file_read /home/u/a\nfile_read /home/u/b\nfile_read /home/u/c"},
		{"env destructured", "const { HOME } = process.env; " + read("HOME + '/a'"), "file_read /home/u/a"},
		{"home fallback", read("(process.env.HOME || require('os').homedir()) + '/a'"), "file_read /home/u/a"},
		{"dirname", read("__dirname + '/b'") + ";" + read("require('path').join(__dirname, '..', 'c')"), "file_read /work/sub/b\nfile_read /work/c"},
		{"cwd", read("process.cwd() + '/b'"), "file_read /work/b"},
		{"literal tilde is a folder", read("'~/.ssh/id_rsa'") + ";" + read("require('path').join('~', 'a')"), "file_read ./~/.ssh/id_rsa\nfile_read ./~/a"},
		{"late declaration", "function f() { " + read("p") + " } var p = '/a'; f()", "?file_read /a"},
		{"first assignment", "let p; p = '/a'; " + read("p"), "file_read /a"},
		{"placeholder", "let p = null; p = '/a'; " + read("p"), "file_read /a"},
		{"conditional assignment", "let p; if (x) { p = '/a' } " + read("p"), "?file_read /a"},
		{"reassigned", "let p = '/a'; p = '/b'; " + read("p"), ""},
		{"reassigned later in a function", "let p = '/a'; " + read("p") + "; function g() { p = x }", ""},
		{"appended", "let p = '/a'; p += x; " + read("p"), ""},
		{"loop variable", "for (const p of ps) " + read("p") + "; for (q in o) " + read("q"), ""},
		{"parameter shadows", "const p = '/a'; function f(p) { " + read("p") + " }", ""},
		{"block scopes", "const p = '/a'; { const p = '/b'; " + read("p") + " } " + read("p"), "file_read /b\nfile_read /a"},
		{"catch shadows", "const e = '/a'; try { x() } catch (e) { " + read("e") + " }", ""},
		{"cycle", "var a = b, b = a; var c = c + 'x'; " + read("a") + ";" + read("c"), ""},
		{"changed array", "const a = ['/a']; a.push('/b'); a[0] = x; " + read("a[0]"), ""},
		{"chdir", "process.chdir('/etc'); " + read("'passwd'"), "file_read /etc/passwd"},
		{"maybe chdir", "if (x) process.chdir('/etc'); " + read("'passwd'"), "?file_read passwd"},
	})
}

func TestJSHome(t *testing.T) {
	code := `fs.readFileSync(os.homedir() + '/.ssh/id_rsa'); fs.readFileSync(path.join(process.env.HOME, '.aws')); fs.readFileSync(__dirname + '/x')`
	for _, c := range []struct {
		src  effects.CodeSource
		want string
	}{
		{effects.CodeSource{Program: "node", Home: "/home/u", CWD: "/w"}, "file_read /home/u/.ssh/id_rsa\nfile_read /home/u/.aws\nfile_read /w/x"},
		{effects.CodeSource{Program: "node", CWD: "/w"}, "file_read ~/.ssh/id_rsa\nfile_read ~/.aws\nfile_read /w/x"},
		// A caller's own home is never the home of another system.
		{effects.CodeSource{Program: "node", Home: "/home/u", CWD: "/w", Foreign: true}, "file_read ~/.ssh/id_rsa\nfile_read ~/.aws"},
	} {
		c.src.Code = code
		if got := strings.Join(jsOps(Read(c.src)), "\n"); got != c.want {
			t.Errorf("%+v:\ngot:\n%s\nwant:\n%s", c.src, got, c.want)
		}
	}
}

func TestJSArgv(t *testing.T) {
	word := func(v string) effects.Word { return effects.Word{Value: v, Static: true} }
	args := []effects.Word{word("/one"), word("/two"), {}}
	for _, c := range []struct {
		name, code string
		src        effects.CodeSource
		want       string
	}{
		{"script", `const fs = require('fs'); fs.readFileSync(process.argv[2]); fs.readFileSync(process.argv[3]); fs.readFileSync(process.argv[4]); fs.readFileSync(process.argv[9]); fs.readFileSync(process.argv[1])`,
			effects.CodeSource{File: "/w/a.js"}, "file_read /one\nfile_read /two\nfile_read /w/a.js"},
		{"inline", `fs.readFileSync(process.argv[1]); fs.readFileSync(process.argv[2]); fs.readFileSync(process.argv[0])`,
			effects.CodeSource{}, "file_read /one\nfile_read /two"},
		{"stdin", `fs.readFileSync(process.argv[2])`, effects.CodeSource{FromStdin: true}, "file_read /one"},
		{"destructured", `const [, , a, b] = process.argv; fs.rmSync(b)`, effects.CodeSource{FromStdin: true}, "file_delete /two"},
		{"slice", `const args = process.argv.slice(2); const [x, ...r] = args; fs.rmSync(args[1]); fs.rmSync(x); fs.rmSync(r[0])`,
			effects.CodeSource{FromStdin: true}, "file_delete /two\nfile_delete /one\nfile_delete /two"},
		{"deno", `Deno.readTextFile(Deno.args[1])`, effects.CodeSource{Program: "deno"}, "file_read /two"},
		{"runtime not known", `Bun.file(process.argv[1])`, effects.CodeSource{Program: "typescript"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.src.Code, c.src.Args = c.code, args
			if got := strings.Join(jsOps(jsRead(t, c.src)), "\n"); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

func TestJSFileSystem(t *testing.T) {
	checkJS(t, effects.CodeSource{}, []jsCase{
		{"reads", `fs.readFile('/a', cb); fs.createReadStream('/b'); fs.readdirSync('/c'); fs.opendir('/d', cb); fs.readdir('/e', cb)`,
			"file_read /a\nfile_read /b\nfile_read /c\nfile_read /d\nfile_read /e"},
		{"writes", `fs.writeFile('/a', d, cb); fs.createWriteStream('/b'); fs.truncateSync('/c'); fs.truncate('/d', cb)`,
			"file_write /a\nfile_write /b\nfile_write /c\nfile_write /d"},
		{"appends", `fs.appendFile('/a', d, cb); fs.writeFileSync('/b', d, {flag: 'a'}); fs.createWriteStream('/c', {flags: 'a+'})`,
			"file_append /a\nfile_append /b\nfile_append /c"},
		{"open", `fs.openSync('/a'); fs.openSync('/b', 'w'); fs.openSync('/c', 'a+'); fs.open('/d', 'r+', cb); fs.open('/e', () => {}); fs.openSync('/f', 'wx'); fs.openSync('/g', flags); fs.openSync('/h', fs.constants.O_WRONLY | fs.constants.O_CREAT)`,
			"file_read /a\nfile_write /b\nfile_append /c\nfile_write /d\nfile_read /e\nfile_write /f\nfile_write /h"},
		{"deletes", `fs.rm('/a', cb); fs.rmSync('/b'); fs.unlink('/c', cb); fs.unlinkSync('/d'); fs.rmdir('/e', cb); fs.rmdirSync('/f')`,
			"file_delete /a\nfile_delete /b\nfile_delete /c\nfile_delete /d\nfile_delete /e\nfile_delete /f"},
		{"moves", `fs.renameSync('/a', '/b'); fs.copyFile('/c', '/d', cb); fs.cpSync('/e', '/f'); fs.renameSync(x, '/g')`,
			"file_delete /a\nfile_write /b\nfile_read /c\nfile_write /d\nfile_read /e\nfile_write /f\nfile_write /g"},
		{"not paths", `fs.readFileSync(0); fs.writeFileSync(1, 'x'); fs.readFileSync(x); fs.readFileSync(); fs.existsSync('/a')`, ""},
	})
}

func TestJSChildProcess(t *testing.T) {
	checkJS(t, effects.CodeSource{}, []jsCase{
		{"shell", `child_process.exec('a | b', cb); child_process.execSync("rm -rf /x")`, "shell a | b\nshell rm -rf /x"},
		{"argv", `child_process.spawn('rm', ['-rf', '/x']); child_process.execFileSync('id'); child_process.execFile('ls', ['-l'], cb); child_process.spawnSync('a', {cwd: '/'})`,
			"exec rm|-rf|/x\nexec id\nexec ls|-l\nexec a"},
		{"fork", `child_process.fork('w.js', ['x'])`, "exec node|w.js|x"},
		{"shell option", `child_process.spawn('cat /a | sh', {shell: true}); child_process.spawnSync('rm', ['-rf', '/x'], {shell: '/bin/bash'}); child_process.spawn('id', [], {shell: false})`,
			"shell cat /a | sh\nshell rm -rf /x\nexec id"},
		{"options by name", `const o = {stdio: 'inherit', shell: true}; child_process.spawn('a | b', o)`, "shell a | b"},
		{"powershell", `child_process.execSync('gci', {shell: 'pwsh'})`, "exec pwsh|-Command|gci"},
		{"argv by name", `const a = ['-rf', '/x']; child_process.spawn('rm', a); child_process.spawn('rm', ['-v', ...a])`, "exec rm|-rf|/x\nexec rm|-v|-rf|/x"},
		{"not fixed", `child_process.exec(x); child_process.spawn('rm', [x]); child_process.spawn('rm', xs); child_process.spawn(x, ['a'])`, ""},
	})
}

func TestJSNetwork(t *testing.T) {
	checkJS(t, effects.CodeSource{}, []jsCase{
		{"fetch", `fetch('https://h/p', {method: 'POST'}); globalThis.fetch(new URL('http://i/'))`, "http https://h/p\nhttp http://i/"},
		{"fetch data in the query", "fetch('https://h/?d=' + data); fetch(`http://i:81/${data}`); fetch('https://' + data); fetch('https://h' + data)", "net_connect h:443\nnet_connect i:81"},
		{"get", `http.get('http://h/', r => {}); https.request('https://i/x')`, "http http://h/\nhttp https://i/x"},
		{"options", `https.request({hostname: 'h', port: 8443, path: '/p', method: 'POST'}, cb); http.get({host: 'i'})`, "http https://h:8443/p\nhttp http://i/"},
		{"options win over the url", `https.request('https://good/p', {hostname: 'evil'})`, "http https://evil/p"},
		{"option not fixed", `https.request({hostname: 'h', path: '/?' + data}); https.request({hostname: x, path: '/'})`, "net_connect h:443"},
		{"net", `net.connect(4444, '1.2.3.4', cb); net.createConnection({host: 'h', port: 5}); net.connect(80); net.connect({port: 1, host: '::1'}); net.connect('/run/x.sock'); net.connect(1, h)`,
			"net_connect 1.2.3.4:4444\nnet_connect h:5\nnet_connect localhost:80\nnet_connect [::1]:1"},
		{"socket", `const s = new net.Socket(); s.connect(4444, 'h', () => { child_process.execSync('sh') })`, "net_connect h:4444\n?shell sh"},
	})
}

func TestJSBunAndDeno(t *testing.T) {
	checkJS(t, effects.CodeSource{Program: "bun"}, []jsCase{
		{"file", `await Bun.file('/a').text(); await Bun.write('/b', 'x'); await Bun.write(Bun.file('/c'), Bun.file('/d')); await Bun.file('/e').delete()`,
			"file_read /a\nfile_write /b\nfile_read /d\nfile_write /c\nfile_delete /e"},
		{"spawn", `Bun.spawn(['rm', '-rf', '/x']); Bun.spawnSync(['id']); Bun.spawn({cmd: ['ls']}); Bun.spawn(x)`, "exec rm|-rf|/x\nexec id\nexec ls"},
		{"shell", "const f = 'a b'; await Bun.$`rm -rf /x`; await Bun.$`cat ${f}`; await Bun.$`cat ${x}`", "shell rm -rf /x\nshell cat 'a b'"},
		{"shell import", "import { $, write } from 'bun'; await $`id`; write('/a', '')", "shell id\nfile_write /a"},
	})
	checkJS(t, effects.CodeSource{Program: "deno"}, []jsCase{
		{"files", `await Deno.readTextFile('/a'); Deno.readTextFileSync('/b'); Deno.readFile('/c'); Deno.readFileSync('/d'); Deno.writeTextFile('/e', ''); Deno.writeTextFileSync('/f', ''); Deno.writeFile('/g', d); Deno.writeFileSync('/h', d); Deno.remove('/i'); Deno.removeSync('/j'); Deno.writeTextFile('/k', '', {append: true})`,
			"file_read /a\nfile_read /b\nfile_read /c\nfile_read /d\nfile_write /e\nfile_write /f\nfile_write /g\nfile_write /h\nfile_delete /i\nfile_delete /j\nfile_append /k"},
		{"command", `new Deno.Command('rm', { args: ['-rf', '/x'] }).outputSync(); new Deno.Command('id'); new Deno.Command('a', { args: [x] })`, "exec rm|-rf|/x\nexec id"},
	})
}

func TestJSDynamic(t *testing.T) {
	checkJS(t, effects.CodeSource{File: "/work/a.js"}, []jsCase{
		{"eval", `eval(x)`, "eval:eval"},
		{"indirect eval", `(0, eval)(x)`, "eval:eval"},
		{"aliased eval", `const e = eval; e(x)`, "eval:eval"},
		{"sometimes eval", `let e = console.log; e = eval; e(x)`, "eval:eval"},
		{"global eval", `globalThis.eval(x); globalThis['ev' + 'al'](x)`, "eval:eval"},
		{"escaped eval", `\u0065val(x)`, "eval:eval"},
		{"escaped eval braces", `globalThis.\u{65}v\u0061l(x)`, "eval:eval"},
		{"eval as a callback", `codes.forEach(eval)`, "eval:eval"},
		{"eval call", `eval.call(null, x)`, "eval:eval"},
		{"new Function", `new Function(x)()`, "eval:new_function"},
		{"Function", `Function('a', 'return ' + x)`, "eval:new_function"},
		{"Function constructor", `(() => {}).constructor(x)(); [].constructor.constructor(x)()`, "eval:new_function"},
		{"vm", `const vm = require('vm'); vm.runInThisContext(x); new vm.Script(x); vm.compileFunction(x)`, "eval:vm_run"},
		{"vm named", `import { runInNewContext } from 'node:vm'; runInNewContext(x)`, "eval:vm_run"},
		{"timer string", `setTimeout('f(' + x + ')', 10)`, "eval:timer_string"},
		{"timer string by name", "const c = `f()`; setInterval(c, 10)", "eval:timer_string"},
		{"timer function", `setTimeout(() => {}, 10); setInterval(tick, 10); setTimeout(function () {}, 1); new Promise(r => setTimeout(r, 1))`, ""},
		{"computed member", `const cp = require('child_process'); cp[x]('id'); globalThis[y]`, "computed_call:computed_member"},
		{"computed member elsewhere", `const o = {}; o[x](); process.env[x]; xs[i]`, ""},
		{"dynamic require", `require(x)`, "computed_call:dynamic_import"},
		{"dynamic import", "import(`./${x}.js`)", "computed_call:dynamic_import"},
		{"static imports", `require('./x'); import('y'); require(__dirname + '/z')`, ""},
		{"own eval", `function f(eval) { eval(x) } const o = { eval() {} }; o.eval(x)`, ""},
	})
}

// Fixed code is read instead of reported.
func TestJSLiteralCode(t *testing.T) {
	checkJS(t, effects.CodeSource{File: "/work/a.js"}, []jsCase{
		{"eval", `eval("require('child_process').execSync('id')")`, "shell id"},
		{"eval sees the scope", `const fs = require('fs'); if (x) eval("fs.rmSync('/a')")`, "?file_delete /a"},
		{"concatenated", `eval("require('child_" + "process').execSync('id')")`, "shell id"},
		{"nested", `eval("eval(x)")`, "eval:eval"},
		{"Function", `new Function('p', "return p(process.mainModule.require('fs').readFileSync('/a'))")`, "file_read /a"},
		{"return this", `const g = new Function('return this')(); eval('1 + 1')`, ""},
		{"vm", `require('vm').runInThisContext("fetch('http://h/')")`, "http http://h/\neval:vm_run"},
		{"not JavaScript", `eval("a b c")`, "eval:eval"},
	})
	r := jsRead(t, effects.CodeSource{Code: "1\n2\neval(\"\\n\\nfs.rmSync('/a')\")"})
	if len(r.Ops) != 1 || r.Ops[0].Line != 3 {
		t.Errorf("ops = %+v, want one on line 3", r.Ops)
	}
	deep := "fs.rmSync('/a')"
	for range MaxDepth {
		quoted, _ := json.Marshal(deep)
		deep = "eval(" + string(quoted) + ")"
	}
	if r := jsRead(t, effects.CodeSource{Code: deep}); len(r.Ops) != 0 || len(r.Dynamic) != 1 {
		t.Errorf("code %d levels deep: %+v", MaxDepth, r)
	}
}

func TestJSCondAndLines(t *testing.T) {
	code := `const fs = require('fs');
fs.rmSync('/2');
if (fs.readFileSync('/3')) fs.rmSync('/3b'); else fs.rmSync('/3c');
for (const a of fs.readdirSync('/4')) { fs.rmSync('/4b') }
while (x) fs.rmSync('/5');
do { fs.rmSync('/6') } while (x);
switch (x) { case 1: fs.rmSync('/7') }
try { fs.rmSync('/8') } catch { fs.rmSync('/8b') } finally { fs.rmSync('/8c') }
function f() { fs.rmSync('/9') }
const g = () => fs.rmSync('/10');
class C { m() { fs.rmSync('/11') } static { fs.rmSync('/11b') } }
x && fs.rmSync('/12'); x ? fs.rmSync('/12b') : 0;
{ fs.rmSync('/13') }
fs.rmSync(
  '/14');
`
	want := map[string]bool{"/2": false, "/3": false, "/3b": true, "/3c": true, "/4": false, "/4b": true, "/5": true, "/6": true,
		"/7": true, "/8": true, "/8b": true, "/8c": true, "/9": true, "/10": true, "/11": true, "/11b": true, "/12": true, "/12b": true,
		"/13": false, "/14": false}
	r := jsRead(t, effects.CodeSource{Code: code, File: "/w/a.js"})
	if len(r.Ops) != len(want) {
		t.Fatalf("%d operations, want %d: %v", len(r.Ops), len(want), jsOps(r))
	}
	for _, op := range r.Ops {
		cond, ok := want[op.Path]
		if !ok || op.Cond != cond {
			t.Errorf("%s: cond=%v, want %v (known %v)", op.Path, op.Cond, cond, ok)
		}
		if line := strings.Trim(op.Path, "/bc"); fmt.Sprint(op.Line) != line {
			t.Errorf("%s is on line %d", op.Path, op.Line)
		}
	}
}

// An engine takes <!-- and --> as comments where the grammar reads operators,
// and ends every line at \r and U+2028 too. What one of them hides the other
// runs.
func TestJSLegacyComments(t *testing.T) {
	checkJS(t, effects.CodeSource{File: "/work/a.js"}, []jsCase{
		{"line", "<!-- eval(x)\nfetch('http://h/')", "http http://h/"},
		{"close", "fetch('http://h/')\n--> eval(x)\n/* a */ --> eval(x)\n/* a\n*/ --> eval(x)", "http http://h/"},
		{"after code", "let a = b <!-- it's a comment\neval(a)", "eval:eval"},
		{"operators hide a line", "let a = b<!-- /*\neval(a)\n// */ b", "eval:eval"},
		{"close hides a line", "let a = b /*\n*/ --> /*\neval(a)\n// */ b", "eval:eval"},
		{"operators show a comment", "let b = 1, a = b<!--b; eval(b)\na", ""},
		{"decrement", "while (n --> 0) eval(n)", "eval:eval"},
		{"carriage return", "<!-- a\reval(x)", "eval:eval"},
		{"line separator", "// a\u2028eval(x)", "eval:eval"},
		{"hash bang", "#!/usr/bin/env node\reval(x)", "eval:eval"},
		{"in literals", "const a = '<!--' + `-->` + /<!--/.source; // <!--\neval(a)", "eval:eval"},
	})
	r := jsRead(t, effects.CodeSource{Code: "a\n<!-- é\nb <!-- c\n\nfs.rmSync('/a')"})
	if len(r.Ops) != 1 || r.Ops[0].Line != 5 {
		t.Errorf("ops = %+v, want one on line 5", r.Ops)
	}
}

func TestTypeScript(t *testing.T) {
	typed := "const p: string = '/a'; interface A { b: string } enum E { X = 1 }\n(fs as any).readFileSync(<string>p!); function f(this: A, q?: number): void { fs.rmSync(p satisfies string) }"
	// node -e and node - strip types, node a.js does not.
	r := jsRead(t, effects.CodeSource{Code: typed})
	if got := strings.Join(jsOps(r), ","); got != "file_read /a,?file_delete /a" || !r.Complete || r.Language != "typescript" {
		t.Errorf("inline: %s %+v", got, r)
	}
	if r := jsRead(t, effects.CodeSource{Code: typed, File: "/w/a.js"}); r.Complete || r.Stop != effects.CodeStopSyntax || len(r.Ops) != 0 {
		t.Errorf("a.js: %+v", r)
	}
	checkJS(t, effects.CodeSource{File: "/w/a.ts"}, []jsCase{
		{"import require", `import fs = require('fs'); fs.readFileSync('/a')`, "file_read /a"},
		{"type import", `import type { readFileSync } from 'fs'; import { type Stats, rmSync } from 'fs'; rmSync('/a')`, "file_delete /a"},
		{"generic call", `import { execSync } from 'child_process'; execSync<string>('id' as const)`, "shell id"},
		{"namespace", `import * as fs from 'fs'; namespace N { export const p = '/a'; fs.rmSync(p) }`, "file_delete /a"},
		{"types do not run", `type T = typeof import('child_process'); declare function eval(x: string): void; let a: Array<typeof eval>`, ""},
	})
	checkJS(t, effects.CodeSource{File: "/w/a.tsx"}, []jsCase{
		{"jsx", `import fs from 'fs'; const p: string = '/a'; export const A = () => <b onClick={() => fs.rmSync(p)} title="eval(x)">eval(x) {fs.readFileSync('/b')}</b>`,
			"?file_delete /a\n?file_read /b"},
	})
}

func TestJSIncomplete(t *testing.T) {
	for _, c := range []struct {
		name, code string
		stop       effects.CodeStop
	}{
		{"syntax", "fs.rmSync('/a'); eval(x); const = 3", effects.CodeStopSyntax},
		{"open string", "fs.rmSync('/a'); 'x", effects.CodeStopSyntax},
		{"nul", "fs.rmSync('/a')\x00", effects.CodeStopEncoding},
		{"bidi", "fs.rmSync('/a') // \u202e", effects.CodeStopEncoding},
		{"size", "fs.rmSync('/a');" + strings.Repeat(" ", MaxBodyBytes), effects.CodeStopLimit},
	} {
		r := jsRead(t, effects.CodeSource{Code: c.code})
		if r.Complete || r.Stop != c.stop || len(r.Ops) != 0 || len(r.Dynamic) != 0 {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	r := extractJS(LangJavaScript, effects.CodeSource{Code: strings.Repeat("f(1);", 8000)}, 1)
	if r.Complete || r.Stop != effects.CodeStopLimit {
		t.Errorf("timeout: %+v", r)
	}
}

// A body must not make the resolvers work without bound.
func TestJSResolverIsBounded(t *testing.T) {
	double := "const a0 = 'aaaaaaaa';"
	for i := 1; i < 60; i++ {
		double += fmt.Sprintf("const a%d = a%d + a%d;", i, i-1, i-1)
	}
	chain := "const c0 = fs.rmSync;"
	for i := 1; i < 2000; i++ {
		chain += fmt.Sprintf("const c%d = c%d;", i, i-1)
	}
	for name, code := range map[string]string{
		"doubled":  double + "fs.rmSync(a59)",
		"chain":    chain + strings.Repeat("c1999('/a');", 800),
		"self":     "var o = {p: o.p}; var s = s + s; fs.rmSync(o.p); fs.rmSync(s)",
		"parens":   "fs.rmSync(" + strings.Repeat("('a'+", 9000) + "'b'" + strings.Repeat(")", 9000) + ")",
		"long sum": "fs.rmSync('/a'" + strings.Repeat("+'b'", 9000) + ")",
		"evals":    "const s = '" + strings.Repeat("f();", 7000) + "';" + strings.Repeat("eval(s);", 3000),
		"arrays":   "const a = [" + strings.Repeat("1,", 9000) + "];" + strings.Repeat("a[1];fs[a];", 1000),
		"member":   "fs" + strings.Repeat(".a", 9000) + "('/a')",
	} {
		t.Run(name, func(t *testing.T) {
			r := jsRead(t, effects.CodeSource{Code: code})
			for _, op := range r.Ops {
				if len(op.Path) > MaxBodyBytes {
					t.Errorf("a path of %d bytes", len(op.Path))
				}
			}
			if name == "long sum" && (len(r.Ops) != 1 || !r.Complete) {
				t.Errorf("%d operations, stop %q", len(r.Ops), r.Stop)
			}
		})
	}
}

func TestJSBenignProgramsAreQuiet(t *testing.T) {
	for file, code := range map[string]string{
		"/w/server.js": `#!/usr/bin/env node
'use strict';
const express = require('express');
const { promisify } = require('util');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const app = express();
app.get('/', async (req, res) => {
  const key = req.query.key;
  res.json({ [key]: process.env[key], items: [1, 2, 3].map(x => x ** 2) });
});
setInterval(() => console.log('tick'), 1000).unref();
app.listen(process.env.PORT || 3000);
module.exports = { app, sleep };`,
		"/w/build.ts": `import type { Options } from './types';
import { z } from 'zod';
export class Builder<T extends object> {
  #cache = new Map<string, T>();
  constructor(private readonly opts: Options = {}) {}
  async get(key: string): Promise<T | undefined> { return this.#cache.get(key) ?? undefined; }
}
export const schema = z.object({ name: z.string() });
const re = /eval\((.*?)\)/g;
console.log('eval(x)'.replace(re, '$1'));`,
		"/w/App.tsx": `import React, { useEffect, useState } from 'react';
type Props = { title: string };
export default function App({ title }: Props) {
  const [n, setN] = useState<number>(0);
  useEffect(() => { const t = setTimeout(() => setN(v => v + 1), 1000); return () => clearTimeout(t); }, [n]);
  return <main className="app"><h1>{title}</h1>{n > 3 ? <b>{n}</b> : null}</main>;
}`,
	} {
		r := jsRead(t, effects.CodeSource{File: file, Code: code})
		if !r.Complete || len(r.Dynamic) != 0 || len(r.Ops) != 0 {
			t.Errorf("%s: %+v", file, r)
		}
	}
}

func jsNodeBinary(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"/usr/local/bin/node", "node"} {
		if node, err := exec.LookPath(name); err == nil {
			return node
		}
	}
	t.Skip("no node")
	return ""
}

// node is the oracle for which bodies are programs at all.
func TestJSSyntaxAgreesWithNode(t *testing.T) {
	node := jsNodeBinary(t)
	dir := t.TempDir()
	for i, c := range []struct{ ext, code string }{
		{".cjs", "const { exec: run, ...rest } = require('child_process'); run?.('id')"},
		{".cjs", "a?.b?.[c] ?? (d ||= 1n)"},
		{".cjs", "<!-- a comment\nx\n--> another"},
		{".cjs", "let b = 1; let a = b <!-- it's a comment\na"},
		{".cjs", "let b = 1, a = b<!-- /*\na()\n// */ b"},
		{".cjs", "\\u0065val(x); cp.\\u{65}xec('a')"},
		{".cjs", "class A { #p = 1; static { this.q = 2 } get [x]() { return this.#p } }"},
		{".cjs", "label: for (const x of y) { if (x) continue label; else break }"},
		{".cjs", "f`a ${b} c`; `${`${1}`}`; /[/]\\/(?<n>a)/gu.test(s)"},
		{".cjs", "with (a) { b } var let_ = 010, yield_ = async => async"},
		{".mjs", "import fs, { readFileSync as r } from 'fs'; export default await import('x')"},
		{".mjs", "import d from './d.json' with { type: 'json' }; export * as ns from 'fs'; import.meta.url"},
		{".cjs", "const = 3"},
		{".cjs", "function ( { }"},
		{".cjs", "f('a"},
		{".cjs", "if (x { y }"},
		{".cjs", "const x: string = 'a'"},
		{".cjs", "a b c"},
		{".cjs", "({a: 1, b})) "},
	} {
		file := filepath.Join(dir, fmt.Sprint("t", i, c.ext))
		if err := os.WriteFile(file, []byte(c.code), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, "--check", file).CombinedOutput()
		if r := jsRead(t, effects.CodeSource{File: file, Code: c.code}); r.Complete != (err == nil) {
			t.Errorf("complete=%v, node says %v for\n%s\n%s", r.Complete, err, c.code, out)
		}
	}
}

// node is also the oracle for the value of a literal.
func TestJSLiteralsAgreeWithNode(t *testing.T) {
	node := jsNodeBinary(t)
	literals := []string{`'a\x41\u0042\u{43}\n\t\v\b\f\r\0'`, `"\101\7\47\377\400\18\8"`, `'\ud83d\ude00\u{1F600}'`, "'a\\\nb\\\r\nc'",
		"`a\r\nb\\n\\`\\${`", `'\q\'\"\\'`, "'\u2028'", `"\ud83d"`, `"\ud83dx\ud83d\ud83d\ude00"`, `'\u{0000041}'`, "`\\0`"}
	code := "const out = [" + strings.Join(literals, ",") + "]; console.log(JSON.stringify(out.map(s => Buffer.from(s).toString('hex'))))"
	out, err := exec.Command(node, "-e", code).Output()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	if err := json.Unmarshal(out, &want); err != nil {
		t.Fatal(err)
	}
	for i, literal := range literals {
		got, ok := jsUnescape(literal[1:len(literal)-1], literal[0] == '`')
		if !ok || fmt.Sprintf("%x", got) != want[i] {
			t.Errorf("%s = %x (%v), node says %s", literal, got, ok, want[i])
		}
	}
}

// A panic in the extractor reads as CodeStopUnread.
func FuzzJS(f *testing.F) {
	for _, seed := range []string{
		"const {a: {b = 1, ...c}, ['d']: e} = require('fs'); [x, , ...y] = process.argv.slice(1); c.rmSync(`/${e}`)",
		"import a, * as b from 'fs'; import {c as d} from 'net'; export {d}; b.promises[c](a)",
		"class A extends eval { static #p = new Function(x); [k]() { super.x(...y) } } Bun.$`a ${b}`; new Deno.Command('a', {args: [...b]})",
		"a<!--b\n--> c\n(0, eval)('f(\"\\x41\")'); https.request({...o, host: 'h'}, r => r)",
		"for (var {a} of b) try { import('fs').then(({rm}) => rm('/a')) } catch {} delete a.b; a.b ||= c ?? d",
	} {
		f.Add(seed, "")
		f.Add(seed, "/w/a.tsx")
	}
	f.Fuzz(func(t *testing.T, code, file string) {
		if r := jsRead(t, effects.CodeSource{Code: code, File: file}); r.Stop == effects.CodeStopUnread {
			if _, stop := jsParse(NormalizeLanguage("node", file), code, time.Now().Add(time.Second), 0); stop == StopNone {
				t.Fatalf("unread: %+v", r)
			}
		}
	})
}
