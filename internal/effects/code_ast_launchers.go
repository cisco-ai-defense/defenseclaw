// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"strings"
	"sync"
)

// Project and package runners (poetry run, npx, bundle exec, ...) the second
// pass peels off in front of an interpreter. They are not rows of
// wrapperTable: the first pass and the hooks keep reading such a call as an
// unmodeled program, and stripWrappers asks codeLaunch only under
// Options.CodeASTPass.

// codeLauncher is the argument grammar of one runner form. The lists are space
// separated.
type codeLauncher struct {
	name string
	// sub lists the command words, one of which must come first after the
	// runner's own options; "" when the runner has none.
	sub string
	// valued options take the next word (or --opt=value); switches take none.
	// Any other option leaves the call unaccounted and is read as a switch.
	valued, switches string
	// stop lists the options with which the runner starts no child.
	stop     string
	posSkip  int    // operands before the child (direnv exec DIR CMD)
	toDashes bool   // the operands before -- are the runner's own (mise exec TOOL -- CMD)
	chdir    string // valued options that name the child's working folder
	shell    string // valued options whose value is shell text (npx -c TEXT)
	reads    string // valued options that name a file the runner reads
	module   string // valued options that run a Python module (uv run -m)
	python   string // valued options that name a Python script (uv run --script)
	// pyFiles: a child word ending in .py is run with Python.
	pyFiles bool
	// envPrefix: the child word may carry ENV: (hatch run test:python).
	envPrefix bool
	// fetch is the package registry an ephemeral runner downloads the program
	// from, pkg the valued options that name the package, cached the options
	// with which it downloads nothing, registry the option that names another
	// registry.
	fetch, pkg, cached, registry string
}

const (
	npmRunnerValued  = "-p --package -c --call -w --workspace --registry --prefix --cache --userconfig --loglevel"
	npmRunnerSwitch  = "-y --yes -q --quiet -s --silent --no --no-install --offline --prefer-offline --prefer-online --ignore-existing --workspaces --include-workspace-root --foreground-scripts"
	pnpmValued       = "-C --dir --filter -F --package --reporter --registry --loglevel"
	pnpmSwitch       = "-r --recursive -w --workspace-root -s --silent --parallel --no-bail --offline --prefer-offline --stream"
	uvRunnerValued   = "--with -w --with-editable --with-requirements --python -p --project --directory --group --only-group --no-group --extra --no-extra --package --env-file --index --default-index --index-url -i --extra-index-url --find-links -f --config-file --cache-dir --color --refresh-package --reinstall-package --upgrade-package -P --exclude-newer --prerelease --resolution --link-mode --python-preference --index-strategy --keyring-provider --allow-insecure-host --from --constraints -c --overrides --build-constraints -b --config-setting -C --no-binary-package --no-build-package --python-platform"
	uvRunnerSwitch   = "-q --quiet -v --verbose --frozen --locked --isolated --no-sync --no-project --active --no-dev --dev --only-dev --all-extras --all-groups --all-packages --no-default-groups --offline --no-config --no-cache -n --refresh --reinstall --upgrade -U --exact --no-editable --no-env-file --native-tls --system-certs --managed-python --no-managed-python --no-python-downloads --no-index --no-build --no-binary --no-sources --no-progress --preview --compile-bytecode --no-build-isolation"
	condaValued      = "-n --name -p --prefix --cwd"
	condaSwitch      = "-v --verbose --dev --debug-wrapper-scripts --no-capture-output --live-stream -s"
	npmRegistryHost  = "registry.npmjs.org"
	pypiRegistryHost = "pypi.org"
)

var codeLaunchers = sync.OnceValue(func() map[string][]codeLauncher {
	m := map[string][]codeLauncher{}
	for _, l := range []codeLauncher{
		// Python project runners.
		{name: "poetry", sub: "run", valued: "-C --directory -P --project", chdir: "-C --directory",
			switches: "-q --quiet -n --no-interaction -v -vv -vvv --verbose --no-plugins --no-cache --ansi --no-ansi"},
		{name: "pipenv", sub: "run", valued: "--python", switches: "-q --quiet -v --verbose --site-packages --clear"},
		{name: "pdm", sub: "run", valued: "-p --project -c --config --venv", switches: "-s --site-packages -q --quiet -v --verbose -g --global --recreate", stop: "-l --list -j --json"},
		{name: "hatch", sub: "run", valued: "-e --env -p --project --data-dir --cache-dir --config", switches: "-v --verbose -q --quiet --color --no-color --interactive --no-interactive", envPrefix: true},
		{name: "rye", sub: "run", valued: "--pyproject", stop: "-l --list", pyFiles: true},
		{name: "conda", sub: "run", valued: condaValued, switches: condaSwitch, chdir: "--cwd"},
		{name: "mamba", sub: "run", valued: condaValued, switches: condaSwitch, chdir: "--cwd"},
		{name: "micromamba", sub: "run", valued: condaValued + " -r --root-prefix -a --attach -e --env", switches: condaSwitch + " -d --detach --clean-env", chdir: "--cwd"},
		{name: "uv", sub: "run", valued: uvRunnerValued + " -m --module -s --script --gui-script", switches: uvRunnerSwitch, chdir: "--directory",
			reads: "--env-file --with-requirements", module: "-m --module", python: "-s --script --gui-script", pyFiles: true},
		// Ephemeral Python runners.
		{name: "uvx", valued: uvRunnerValued, switches: uvRunnerSwitch, chdir: "--directory", stop: "--version -V",
			fetch: "pypi", pkg: "--from", cached: "--offline", registry: "--index-url -i --default-index --index"},
		{name: "uv tool", sub: "run", valued: uvRunnerValued, switches: uvRunnerSwitch, chdir: "--directory",
			fetch: "pypi", pkg: "--from", cached: "--offline", registry: "--index-url -i --default-index --index"},
		{name: "pipx", sub: "run", valued: "--spec --python --index-url -i --pip-args --with", switches: "-q --quiet -v --verbose --no-cache --pypackages --system-site-packages --fetch-missing-python",
			pyFiles: true, fetch: "pypi", pkg: "--spec", registry: "--index-url -i"},
		// JavaScript runners.
		{name: "npx", valued: npmRunnerValued, switches: npmRunnerSwitch, stop: "--version -v --help -h", shell: "-c --call",
			fetch: "npm", pkg: "-p --package", cached: "--no --no-install --offline", registry: "--registry"},
		{name: "npm", sub: "exec x", valued: npmRunnerValued, switches: npmRunnerSwitch, shell: "-c --call",
			fetch: "npm", pkg: "-p --package", cached: "--no --no-install --offline", registry: "--registry"},
		{name: "bunx", valued: "-p --package", switches: "--bun --silent --verbose --no-install", stop: "--version --help",
			fetch: "npm", pkg: "-p --package", cached: "--no-install"},
		{name: "bun", sub: "x", valued: "-p --package", switches: "--bun --silent --verbose --no-install",
			fetch: "npm", pkg: "-p --package", cached: "--no-install"},
		{name: "pnpm", sub: "exec", valued: pnpmValued, switches: pnpmSwitch, chdir: "-C --dir"},
		{name: "pnpm", sub: "dlx", valued: pnpmValued, switches: pnpmSwitch, chdir: "-C --dir",
			fetch: "npm", pkg: "--package", cached: "--offline", registry: "--registry"},
		{name: "pnpx", valued: pnpmValued, switches: pnpmSwitch, chdir: "-C --dir",
			fetch: "npm", pkg: "--package", cached: "--offline", registry: "--registry"},
		{name: "yarn", sub: "dlx", valued: "-p --package --cwd", switches: "-q --quiet", chdir: "--cwd", fetch: "npm", pkg: "-p --package"},
		{name: "yarn", sub: "exec", valued: "--cwd", switches: "-s --silent", chdir: "--cwd"},
		// Ruby and generic environment runners.
		{name: "bundle", sub: "exec", valued: "--gemfile", switches: "--keep-file-descriptors --no-color --verbose"},
		{name: "xvfb-run", valued: "-e --error-file -f --auth-file -n --server-num -p --xauth-protocol -s --server-args -w --wait", switches: "-a --auto-servernum -d --auto-display -l --listen-tcp", stop: "-h --help"},
		{name: "mise", sub: "exec x", valued: "-C --cd -E --env -j --jobs -c --command", switches: "-q --quiet -v --verbose -y --yes --raw --no-prepare", chdir: "-C --cd", shell: "-c --command", toDashes: true},
		{name: "direnv", sub: "exec", posSkip: 1},
	} {
		m[l.name] = append(m[l.name], l)
	}
	return m
})

// codeLaunched is what one runner starts.
type codeLaunched struct {
	child       []Word
	chdirs      []Word
	reads       []Word
	fetches     []codeFetch
	unaccounted bool
}

// codeFetch is one package an ephemeral runner downloads.
type codeFetch struct {
	ecosystem string
	pkg       Word
	registry  *Word
}

// codeLaunch reads the words after a runner's name; ok is false when name is no
// runner, or runs no child these rows account for.
func codeLaunch(name string, args []Word) (codeLaunched, bool) {
	if name == "uv" && len(args) > 0 && args[0].Static && args[0].Value == "tool" {
		name, args = "uv tool", args[1:]
	}
	for _, l := range codeLaunchers()[name] {
		if out, ok := l.read(args); ok {
			return out, true
		}
	}
	return codeLaunched{}, false
}

func (l codeLauncher) read(args []Word) (out codeLaunched, ok bool) {
	var packages []Word
	var registry *Word
	offline := false
	inSub := l.sub == ""
	i := 0
options:
	for i < len(args) {
		a := args[i]
		if !a.Static {
			break
		}
		v := a.Value
		if v == "--" {
			i++
			break
		}
		if len(v) < 2 || v[0] != '-' {
			if inSub {
				break
			}
			if !listHas(l.sub, v) {
				return out, false
			}
			inSub = true
			i++
			continue
		}
		opt, inline, has := v, "", false
		if strings.HasPrefix(v, "--") {
			opt, inline, has = strings.Cut(v, "=")
		} else if len(v) > 2 && listHas(l.valued, v[:2]) {
			opt, inline, has = v[:2], strings.TrimPrefix(v[2:], "="), true
		}
		i++
		if listHas(l.stop, opt) {
			return out, false
		}
		if listHas(l.cached, opt) {
			offline = true
		}
		if !listHas(l.valued, opt) {
			if !listHas(l.switches, opt) && !l.switchCluster(opt) {
				out.unaccounted = true
			}
			continue
		}
		val := literalWord(inline)
		if !has {
			if i >= len(args) {
				return out, false
			}
			val = args[i]
			i++
		}
		switch {
		case !inSub && !listHas(l.chdir, opt):
			// An option of the runner before its command word.
		case listHas(l.chdir, opt):
			out.chdirs = append(out.chdirs, val)
		case listHas(l.shell, opt):
			out.child = shellChild(val)
			break options
		case listHas(l.module, opt):
			out.child = append([]Word{literalWord("python3"), literalWord("-m"), val}, args[i:]...)
			break options
		case listHas(l.python, opt):
			out.child = append([]Word{literalWord("python3"), val}, args[i:]...)
			break options
		case listHas(l.reads, opt):
			out.reads = append(out.reads, val)
		case listHas(l.pkg, opt):
			packages = append(packages, val)
		case listHas(l.registry, opt):
			registry = &val
		}
	}
	if !inSub {
		return out, false
	}
	if out.child == nil {
		child := args[i:]
		if l.toDashes {
			for j, a := range child {
				if a.Static && a.Value == "--" {
					child = child[j+1:]
					break
				}
				if a.Static && listHas(l.shell, a.Value) && j+1 < len(child) {
					child = shellChild(child[j+1])
					break
				}
			}
		}
		for s := 0; s < l.posSkip && len(child) > 0; s++ {
			child = child[1:]
		}
		child = dropDashes(child)
		if len(child) == 0 {
			return out, false
		}
		out.child = l.childArgv(child, &packages)
	}
	if l.fetch != "" && !offline {
		for _, p := range packages {
			if p.Static && (strings.HasPrefix(p.Value, ".") || strings.HasPrefix(p.Value, "/") || strings.HasPrefix(p.Value, "file:")) {
				continue // a package on this disk
			}
			out.fetches = append(out.fetches, codeFetch{ecosystem: l.fetch, pkg: p, registry: registry})
		}
	}
	return out, true
}

// switchCluster reports short switches written together (-qv).
func (l codeLauncher) switchCluster(opt string) bool {
	if strings.HasPrefix(opt, "--") || len(opt) < 3 {
		return false
	}
	for _, r := range opt[1:] {
		if !listHas(l.switches, "-"+string(r)) {
			return false
		}
	}
	return true
}

// childArgv is the argv the runner starts for its operands. An ephemeral runner
// given no package option downloads the package its first operand names, and
// runs the program of that name.
func (l codeLauncher) childArgv(child []Word, packages *[]Word) []Word {
	first := child[0]
	if !first.Static {
		if l.fetch != "" && len(*packages) == 0 {
			*packages = append(*packages, first)
		}
		return child
	}
	v := first.Value
	if l.pyFiles && (strings.HasSuffix(v, ".py") || strings.HasSuffix(v, ".pyw") || v == "-") {
		return append([]Word{literalWord("python3")}, child...)
	}
	if l.envPrefix {
		if _, cmd, found := strings.Cut(v, ":"); found && cmd != "" && !strings.ContainsAny(v, `/\`) {
			return append([]Word{literalWord(cmd)}, child[1:]...)
		}
	}
	if l.fetch == "" {
		return child
	}
	bin := packageProgram(l.fetch, v)
	if len(*packages) == 0 && codeFamily(bin) != "python" {
		*packages = append(*packages, first) // uvx python runs the interpreter, no package
	}
	if bin == "" || bin == v {
		return child
	}
	return append([]Word{literalWord(bin)}, child[1:]...)
}

// packageProgram is the program a package spec runs: the name without its scope
// and version (@scope/tool@1.2 and tool==1.2 run tool).
func packageProgram(ecosystem, spec string) string {
	if strings.Contains(spec, "://") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
		return spec
	}
	if ecosystem == "npm" {
		name := spec
		if at := strings.LastIndexByte(name, '@'); at > 0 {
			name = name[:at]
		}
		if slash := strings.LastIndexByte(name, '/'); slash >= 0 {
			name = name[slash+1:]
		}
		return name
	}
	if cut := strings.IndexAny(spec, "@=<>!~[; "); cut > 0 {
		return spec[:cut]
	}
	return spec
}

// applyCodeLaunch records what a runner does for its child beside starting it.
func (w *walker) applyCodeLaunch(l codeLaunched) {
	for _, d := range l.chdirs {
		if d.Static {
			w.spec.chdirs = append(w.spec.chdirs, d.Value)
			w.spec.chdirSet = true
		} else {
			w.spec.cwdDyn = true
		}
	}
	for _, r := range l.reads {
		w.wrapOuts = append(w.wrapOuts, wrapperOutput{word: r, role: RoleRead})
	}
	w.launchFetches = append(w.launchFetches, l.fetches...)
}

// codeFetchEffect is the download an ephemeral runner makes before it runs the
// package. It is conditional: a runner with the package in its cache, or
// installed in the project, downloads nothing.
func (w *walker) codeFetchEffect(f codeFetch, origin Origin) Effect {
	e := Effect{Kind: KindNetworkFetch, Cond: true, RoleState: RoleStateKnown, TargetState: TargetStateKnown,
		Target: Target{Type: TargetURL, Flavor: w.o.flavor(), Link: LinkNotChecked}, Origin: origin}
	if !f.pkg.Static {
		e.addReason(ReasonDynamicExpansion, ScopeTarget)
		return e
	}
	spec := f.pkg.Value
	if at := strings.Index(spec, "://"); at > 0 {
		// git+https://host/repo, name @ https://host/file.whl: the host is named.
		w.fillURL(&e, operand{value: spec[strings.LastIndexAny(spec[:at], "+@= ")+1:], static: true})
	} else {
		host := npmRegistryHost
		if f.ecosystem == "pypi" {
			host = pypiRegistryHost
		}
		e.Target.Scheme, e.Target.Host = "pkg", host
		e.Target.URL = cap4k("pkg:" + f.ecosystem + "/" + spec)
		if f.registry != nil {
			w.fillURL(&e, operand{value: f.registry.Value, static: f.registry.Static})
		}
	}
	e.Target.Spelling = cap4k(spec)
	return e
}
