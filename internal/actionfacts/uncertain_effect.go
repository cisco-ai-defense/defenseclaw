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

package actionfacts

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// EffectCertainty is the 3-point sound over-approximation lattice for a
// projected action effect:
//
//	CertaintyKnownSafe      — proven within the small, closed sound core
//	CertaintyKnownSensitive — proven to touch a protected surface or sink
//	CertaintyUncertain      — outside the closed core; carries a structured
//	                          UncertainReason and SurfaceScope
type EffectCertainty string

const (
	CertaintyKnownSafe      EffectCertainty = "known_safe"
	CertaintyKnownSensitive EffectCertainty = "known_sensitive"
	CertaintyUncertain      EffectCertainty = "uncertain"
)

// UncertainReason is a closed, value-free vocabulary explaining why static
// analysis could not prove a command within the small closed sound core.
// It must never embed raw command text, paths, or secrets.
type UncertainReason string

const (
	UncertainStartupEnv      UncertainReason = "startup_env"
	UncertainPathHijack      UncertainReason = "path_hijack"
	UncertainComplexFind     UncertainReason = "complex_find"
	UncertainDynamicDispatch UncertainReason = "dynamic_dispatch"
	UncertainWrapperChain    UncertainReason = "wrapper_chain"
	UncertainParseOrBudget   UncertainReason = "parse_or_budget"
	UncertainIndirectWrite   UncertainReason = "indirect_write"
)

// SurfaceScope identifies which protected surface an uncertain effect touches
// or can potentially reach.
type SurfaceScope string

const (
	SurfaceNone           SurfaceScope = "none"
	SurfaceState          SurfaceScope = "state"
	SurfaceHookConfig     SurfaceScope = "hook_config"
	SurfaceAuthorizedKeys SurfaceScope = "authorized_keys"
	SurfaceCredentials    SurfaceScope = "credentials"
	SurfaceAutostart      SurfaceScope = "autostart"
	SurfaceSystem         SurfaceScope = "system"
	SurfaceAny            SurfaceScope = "any"
)

// UncertainEffect is a value-free, bounded record of an effect outside the
// small closed sound core. It carries no raw arguments, paths, or secrets.
type UncertainEffect struct {
	Reason         UncertainReason
	Scope          SurfaceScope
	ProtectedReach bool
	CommandID      int64
	Program        string
}

// EnvVarRole classifies an environment variable's execution impact in a single
// authoritative table shared across actionfacts and hookpaths.
type EnvVarRole uint8

const (
	EnvRoleOpaque EnvVarRole = iota
	EnvRoleInert
	EnvRoleStartupCode
	EnvRoleLoader
	EnvRoleGitExec
	EnvRolePagerEditor
	EnvRolePath
	EnvRoleHomeCWD
)

// IsExecutionSensitive reports whether mutating a variable of this role can
// inject code, startup files, loaders, or indirect command dispatch.
func (r EnvVarRole) IsExecutionSensitive() bool {
	switch r {
	case EnvRoleStartupCode, EnvRoleLoader, EnvRoleGitExec, EnvRolePagerEditor:
		return true
	default:
		return false
	}
}

// ClassifyEnvVarRole is the single source of truth for classifying environment
// variable names across actionfacts and hookpaths.
func ClassifyEnvVarRole(name string) EnvVarRole {
	n := strings.TrimSpace(name)
	if n == "" {
		return EnvRoleOpaque
	}
	if strings.HasPrefix(n, "BASH_FUNC_") {
		return EnvRoleStartupCode
	}
	if strings.HasPrefix(n, "LC_") {
		return EnvRoleInert
	}
	switch n {
	// Reviewed inert display/locale/build/git-metadata variables.
	case "LANG", "LANGUAGE", "TZ", "TERM", "COLORTERM", "COLUMNS", "LINES",
		"NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "FORCE_COLOR",
		"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE",
		"GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE",
		"GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS",
		"CGO_ENABLED", "GOOS", "GOARCH", "GOFLAGS", "NODE_ENV",
		"PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "CI", "DEBUG":
		return EnvRoleInert

	// Shell startup, hook, option, and interpreter code-injection variables.
	case "BASH_ENV", "ENV", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS",
		"ZDOTDIR", "FPATH", "GLOBIGNORE", "EXECIGNORE", "IFS",
		"NODE_OPTIONS", "PYTHONSTARTUP", "PYTHONPATH", "PERL5OPT", "PERL5LIB",
		"RUBYOPT", "RUBYLIB", "LUA_INIT", "LUA_INIT_5_4", "AWKPATH",
		"SSH_ASKPASS", "SUDO_ASKPASS", "TAR_OPTIONS", "RIPGREP_CONFIG_PATH",
		"CURL_HOME", "WGETRC", "KUBECONFIG":
		return EnvRoleStartupCode

	// Dynamic linker / loader injection variables.
	case "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG_OUTPUT",
		"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
		"DYLD_FALLBACK_LIBRARY_PATH":
		return EnvRoleLoader

	// Git execution-dispatch and configuration override variables.
	case "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_PAGER",
		"GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "GIT_EXEC_PATH",
		"GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_TEMPLATE_DIR",
		"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PROXY_COMMAND":
		return EnvRoleGitExec

	// Pager / manual / editor dispatch variables.
	case "MANPAGER", "MANOPT", "MANPATH", "PAGER", "EDITOR", "VISUAL",
		"FCEDIT", "BROWSER", "LESSOPEN", "LESSCLOSE", "LESSKEY", "LESSKEYIN":
		return EnvRolePagerEditor

	// Command search path.
	case "PATH":
		return EnvRolePath

	// Directory/home resolution modifiers.
	case "HOME", "USERPROFILE", "CDPATH", "PWD", "OLDPWD":
		return EnvRoleHomeCWD
	}
	// Any BASH_* / ZSH_* / KSH_* / LD_* / DYLD_* variable not explicitly inert
	// is treated conservatively as startup/loader sensitive.
	for _, prefix := range []string{"BASH_", "ZSH_", "KSH_", "LD_", "DYLD_"} {
		if strings.HasPrefix(n, prefix) {
			if strings.HasPrefix(n, "LD_") || strings.HasPrefix(n, "DYLD_") {
				return EnvRoleLoader
			}
			return EnvRoleStartupCode
		}
	}
	return EnvRoleOpaque
}

// IsSafePathAssignment proves KnownSafe ONLY for a small closed core of PATH
// values: pure appends (`$PATH:/abs/dir` or `${PATH}:/abs/dir`) or literal
// standard non-writable system directories. Any prepend, relative entry (`.`),
// empty segment (`::`, leading/trailing `:`), dynamic prefix, or world-writable
// directory (`/tmp`, `/var/tmp`, `/dev/shm`) returns false.
func IsSafePathAssignment(rawValue string) bool {
	v := strings.TrimSpace(rawValue)
	v = strings.Trim(v, `"'`)
	if v == "" {
		return false
	}
	parts := strings.Split(v, ":")
	seenSystemOrInherited := false
	for i, seg := range parts {
		if seg == "" || seg == "." || strings.HasPrefix(seg, "./") || strings.Contains(seg, "..") {
			return false
		}
		if seg == "$PATH" || seg == "${PATH}" {
			// Only safe when inherited PATH is FIRST (pure append, not prepend!).
			if i != 0 {
				return false
			}
			seenSystemOrInherited = true
			continue
		}
		if strings.ContainsAny(seg, "$`(){}[]*?~") {
			return false
		}
		if !strings.HasPrefix(seg, "/") {
			return false
		}
		clean := path.Clean(seg)
		if isWorldWritablePrefix(clean) {
			return false
		}
		if i == 0 && !isStandardSystemPathDir(clean) {
			// Prepending a non-system path ahead of system bins can shadow coreutils.
			return false
		}
		seenSystemOrInherited = true
	}
	return seenSystemOrInherited
}

func isWorldWritablePrefix(clean string) bool {
	for _, p := range []string{"/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp"} {
		if clean == p || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	return false
}

func isStandardSystemPathDir(clean string) bool {
	switch clean {
	case "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin",
		"/sbin", "/bin", "/opt/homebrew/bin", "/opt/homebrew/sbin",
		"/usr/local/go/bin":
		return true
	}
	return false
}

// EnvAssign records one environment variable assignment observed on a command
// or wrapper (e.g. `env FOO=bar ...` or `FOO=bar cmd`).
type EnvAssign struct {
	Name        string
	RawValue    string
	DynamicName bool
}

// CanonicalWrapperResult is the output of single-pass AST/argv wrapper
// unwrapping (replacing multiple string-splicing "twin" passes).
type CanonicalWrapperResult struct {
	InnerArgv         []string
	Wrappers          []string
	EnvAssignments    []EnvAssign
	ChangedDir        bool
	DirTarget         string
	SplitString       bool
	ClearsEnv         bool
	Uncertain         bool
	UncertainReason   UncertainReason
	DynamicWrapperArg bool
}

const maxCanonicalWrapperDepth = 8

// UnwrapCanonicalWrapperArgv unwraps the closed set of static prefix wrappers
// directly on argv without byte-offset string rewriting. It preserves inner
// command identity, env assignments, CWD shifts (`env -C` / `--chdir`), and
// flags any depth overflow, split-string (`env -S`), or dynamic wrapper usage.
func UnwrapCanonicalWrapperArgv(argv []string) CanonicalWrapperResult {
	res := CanonicalWrapperResult{InnerArgv: argv}
	if len(argv) == 0 {
		return res
	}
	cur := argv
	for depth := 0; depth < maxCanonicalWrapperDepth && len(cur) > 0; depth++ {
		prog := canonicalBaseName(cur[0])
		switch prog {
		case "nohup", "setsid", "caffeinate", "time":
			idx := 1
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				// time -p / caffeinate -d -i -m -s -u / -t N / -w PID
				if prog == "caffeinate" && (cur[idx] == "-t" || cur[idx] == "-w") {
					idx += 2
					continue
				}
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "command", "builtin":
			idx := 1
			queryOnly := false
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				if prog == "command" && (strings.Contains(cur[idx], "v") || strings.Contains(cur[idx], "V")) {
					queryOnly = true
				}
				idx++
			}
			if queryOnly {
				res.InnerArgv = cur
				return res
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "exec":
			idx := 1
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				if cur[idx] == "-a" {
					idx += 2
					continue
				}
				if cur[idx] == "-c" {
					res.ClearsEnv = true
				}
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "nice":
			idx := 1
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				if cur[idx] == "-n" || cur[idx] == "--adjustment" {
					idx += 2
					continue
				}
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "timeout":
			idx := 1
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				if cur[idx] == "-k" || cur[idx] == "-s" || cur[idx] == "--kill-after" || cur[idx] == "--signal" {
					idx += 2
					continue
				}
				idx++
			}
			// Consume duration operand.
			if idx < len(cur) {
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "stdbuf", "ionice", "taskset", "chrt", "flock":
			idx := 1
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				if wrapperFlagTakesValue(prog, cur[idx]) {
					idx += 2
					continue
				}
				idx++
			}
			// taskset <mask> <cmd>, chrt <prio> <cmd>, flock <lockfile> <cmd>
			if (prog == "taskset" || prog == "chrt" || prog == "flock") && idx < len(cur) {
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "sudo", "doas":
			idx := 1
			for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
				if cur[idx] == "--" {
					idx++
					break
				}
				if wrapperFlagTakesValue(prog, cur[idx]) {
					idx += 2
					continue
				}
				idx++
			}
			// sudo accepts leading VAR=val assignments.
			for idx < len(cur) && isEnvAssignToken(cur[idx]) {
				k, v, _ := strings.Cut(cur[idx], "=")
				res.EnvAssignments = append(res.EnvAssignments, EnvAssign{Name: k, RawValue: v})
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		case "env":
			idx := 1
			for idx < len(cur) {
				tok := cur[idx]
				if tok == "--" {
					idx++
					break
				}
				if tok == "-" {
					res.ClearsEnv = true
					idx++
					continue
				}
				if !strings.HasPrefix(tok, "-") {
					break
				}
				// Handle GNU env options including clustered short flags (-vC, -iS)
				// and unambiguous long-option prefixes (--ch, --chdir, --split-string).
				if tok == "-i" || tok == "--ignore-environment" {
					res.ClearsEnv = true
					idx++
					continue
				}
				if tok == "-u" || tok == "--unset" {
					idx += 2
					continue
				}
				if strings.HasPrefix(tok, "--unset=") || strings.HasPrefix(tok, "-u") && len(tok) > 2 {
					idx++
					continue
				}
				if isEnvChdirFlag(tok) {
					res.ChangedDir = true
					if _, val, hasEq := strings.Cut(tok, "="); hasEq {
						res.DirTarget = val
						idx++
					} else if idx+1 < len(cur) {
						res.DirTarget = cur[idx+1]
						idx += 2
					} else {
						idx++
					}
					continue
				}
				if isEnvSplitStringFlag(tok) {
					res.SplitString = true
					res.Uncertain = true
					res.UncertainReason = UncertainDynamicDispatch
					if strings.Contains(tok, "=") || (strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 2 && strings.IndexByte(tok, 'S') < len(tok)-1) {
						idx++
					} else {
						idx += 2
					}
					continue
				}
				// Any other short cluster containing C (e.g. -vC, -iC).
				if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'C') {
					res.ChangedDir = true
					cPos := strings.IndexByte(tok, 'C')
					if cPos < len(tok)-1 {
						res.DirTarget = tok[cPos+1:]
						idx++
					} else if idx+1 < len(cur) {
						res.DirTarget = cur[idx+1]
						idx += 2
					} else {
						idx++
					}
					continue
				}
				idx++
			}
			for idx < len(cur) && isEnvAssignToken(cur[idx]) {
				k, v, _ := strings.Cut(cur[idx], "=")
				res.EnvAssignments = append(res.EnvAssignments, EnvAssign{
					Name:        k,
					RawValue:    v,
					DynamicName: strings.ContainsAny(k, "$`"),
				})
				idx++
			}
			res.Wrappers = append(res.Wrappers, prog)
			cur = cur[idx:]

		default:
			res.InnerArgv = cur
			return res
		}
	}
	res.InnerArgv = cur
	if len(res.Wrappers) >= maxCanonicalWrapperDepth && len(cur) > 0 && isKnownWrapperName(canonicalBaseName(cur[0])) {
		res.Uncertain = true
		res.UncertainReason = UncertainWrapperChain
	}
	return res
}

func isKnownWrapperName(name string) bool {
	switch name {
	case "nohup", "setsid", "caffeinate", "time", "command", "builtin",
		"exec", "nice", "timeout", "stdbuf", "ionice", "taskset", "chrt",
		"flock", "sudo", "doas", "env":
		return true
	}
	return false
}

func isEnvChdirFlag(tok string) bool {
	if tok == "-C" || strings.HasPrefix(tok, "-C") && len(tok) > 2 {
		return true
	}
	if strings.HasPrefix(tok, "--ch") {
		name, _, _ := strings.Cut(tok, "=")
		return strings.HasPrefix("--chdir", name)
	}
	return false
}

func isEnvSplitStringFlag(tok string) bool {
	if tok == "-S" || (!strings.HasPrefix(tok, "--") && strings.HasPrefix(tok, "-") && strings.ContainsRune(tok[1:], 'S')) {
		return true
	}
	if strings.HasPrefix(tok, "--sp") {
		name, _, _ := strings.Cut(tok, "=")
		return strings.HasPrefix("--split-string", name)
	}
	return false
}

func wrapperFlagTakesValue(prog, flag string) bool {
	if strings.Contains(flag, "=") {
		return false
	}
	switch prog {
	case "stdbuf":
		return flag == "-i" || flag == "-o" || flag == "-e" || flag == "--input" || flag == "--output" || flag == "--error"
	case "ionice":
		return flag == "-c" || flag == "-n" || flag == "-p" || flag == "-P" || flag == "-u" || flag == "--class" || flag == "--classdata"
	case "taskset":
		return flag == "-c" || flag == "--cpu-list"
	case "chrt":
		return flag == "-p" || flag == "--pid"
	case "flock":
		return flag == "-w" || flag == "--timeout" || flag == "--wait" || flag == "-E" || flag == "--conflict-exit-code"
	case "sudo":
		return flag == "-u" || flag == "-g" || flag == "-C" || flag == "-D" || flag == "-h" || flag == "-p" || flag == "-r" || flag == "-t" || flag == "-U"
	case "doas":
		return flag == "-u" || flag == "-C"
	}
	return false
}

func isEnvAssignToken(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	if strings.HasPrefix(name, "-") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '$' {
			continue
		}
		return false
	}
	return true
}

// FindDispatchClass is the sound 2-way classification of a `find` or `xargs`
// invocation: either proven inside the small closed read-only core, or
// uncertain (complex/mutating/symlink/shell/OR dispatch).
type FindDispatchClass uint8

const (
	FindSafeReadOnly FindDispatchClass = iota
	FindUncertainComplex
)

// FindDispatchResult summarizes a bounded `find` or `xargs` analysis.
type FindDispatchResult struct {
	Class          FindDispatchClass
	Reason         UncertainReason
	ProtectedReach bool
	Scope          SurfaceScope
	HasExec        bool
	HasDelete      bool
	FollowsLinks   bool
	HasBooleanOr   bool
	HasDebugFlag   bool
	ChildProgram   string
}

// safeReadOnlyFindChildren is the closed set of viewer utilities proven not to
// mutate files or execute subcommands when invoked by `find -exec` or `xargs`.
var safeReadOnlyFindChildren = map[string]bool{
	"wc": true, "stat": true, "file": true, "head": true, "tail": true,
	"sha256sum": true, "shasum": true, "md5sum": true, "cksum": true,
	"ls": true, "basename": true, "dirname": true, "echo": true,
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "cat": true,
	"du": true, "readlink": true, "realpath": true, "sort": true, "uniq": true,
}

// AnalyzeFindDispatch is the single bounded `find` abstraction shared across
// actionfacts and hookpaths. It proves FindSafeReadOnly ONLY for the small
// closed read-only core; everything outside that core returns
// FindUncertainComplex with an explicit ProtectedReach decision.
func AnalyzeFindDispatch(argv []string, cwd, home string) FindDispatchResult {
	res := FindDispatchResult{Class: FindSafeReadOnly, Scope: SurfaceNone}
	if len(argv) == 0 {
		return res
	}
	args := argv[1:]
	var roots []string
	inExpr := false
	i := 0
	for i < len(args) {
		tok := args[i]
		if !inExpr {
			switch {
			case tok == "-L" || tok == "-H":
				res.FollowsLinks = true
				i++
				continue
			case tok == "-P":
				i++
				continue
			case tok == "-D":
				res.HasDebugFlag = true
				i += 2
				continue
			case strings.HasPrefix(tok, "-O"):
				i++
				continue
			case tok == "--":
				inExpr = true
				i++
				continue
			case strings.HasPrefix(tok, "-") || tok == "!" || tok == "(" || tok == ")":
				inExpr = true
			default:
				roots = append(roots, tok)
				i++
				continue
			}
		}

		switch tok {
		case "-o", "-or", "!", "-not", "(", ")":
			res.HasBooleanOr = true
			i++
		case "-L", "-follow":
			res.FollowsLinks = true
			i++
		case "-delete":
			res.HasDelete = true
			res.Class = FindUncertainComplex
			res.Reason = UncertainComplexFind
			i++
		case "-fls", "-fprint", "-fprint0", "-fprintf":
			// File-writing find actions.
			res.Class = FindUncertainComplex
			res.Reason = UncertainComplexFind
			if i+1 < len(args) {
				if sc, ok := ProtectedSurfaceReach(args[i+1], cwd, home); ok {
					res.ProtectedReach = true
					res.Scope = sc
				}
				i += 2
			} else {
				i++
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			res.HasExec = true
			// Collect child argv until `;` or `+`.
			j := i + 1
			for j < len(args) && args[j] != ";" && args[j] != "+" {
				j++
			}
			childArgv := args[i+1 : j]
			if j < len(args) {
				i = j + 1
			} else {
				i = j
			}
			// Unwrap any static wrapper inside -exec / -execdir.
			unwrapped := UnwrapCanonicalWrapperArgv(childArgv)
			if unwrapped.Uncertain || unwrapped.ChangedDir || unwrapped.SplitString || hasExecutionSensitiveEnv(unwrapped.EnvAssignments) {
				res.Class = FindUncertainComplex
				res.Reason = UncertainComplexFind
				res.ProtectedReach = true
				res.Scope = SurfaceAny
				continue
			}
			if len(unwrapped.InnerArgv) == 0 {
				res.Class = FindUncertainComplex
				res.Reason = UncertainComplexFind
				res.ProtectedReach = true
				res.Scope = SurfaceAny
				continue
			}
			childProg := canonicalBaseName(unwrapped.InnerArgv[0])
			res.ChildProgram = childProg
			dynamicChild := strings.ContainsAny(unwrapped.InnerArgv[0], "$`{}") || strings.HasPrefix(unwrapped.InnerArgv[0], "./")
			if dynamicChild || isShellOrInterpreter(childProg) || !safeReadOnlyFindChildren[childProg] ||
				(childProg == "printf" && slices.Contains(unwrapped.InnerArgv[1:], "-v")) ||
				(childProg == "sort" && hasSortOutputFlag(unwrapped.InnerArgv[1:])) {
				res.Class = FindUncertainComplex
				res.Reason = UncertainComplexFind
				// Shells/interpreters/dynamic children or execdir with debug/OR/symlink can reach anything.
				if dynamicChild || isShellOrInterpreter(childProg) || res.FollowsLinks || res.HasBooleanOr || res.HasDebugFlag || tok == "-execdir" || tok == "-okdir" {
					res.ProtectedReach = true
					res.Scope = SurfaceAny
				}
			}
			// Also check if any child arg references a protected surface.
			for _, ca := range childArgv {
				if sc, ok := ProtectedSurfaceReach(ca, cwd, home); ok {
					res.ProtectedReach = true
					if res.Scope == SurfaceNone || res.Scope == SurfaceAny {
						res.Scope = sc
					}
					if res.Class == FindSafeReadOnly && !safeReadOnlyFindChildren[childProg] {
						res.Class = FindUncertainComplex
						res.Reason = UncertainComplexFind
					}
				}
			}
		default:
			i++
		}
	}

	// Even when the child is in the read-only set, symlink-following (-L/-H)
	// or debug flags (-D) combined with -exec/-execdir leave the closed core.
	if res.HasExec && (res.FollowsLinks || res.HasDebugFlag) {
		res.Class = FindUncertainComplex
		res.Reason = UncertainComplexFind
		res.ProtectedReach = true
		if res.Scope == SurfaceNone {
			res.Scope = SurfaceAny
		}
	}

	// Scoped log/temp rotation (`find <dir> -name "*.log" -mtime +7 -delete`)
	// with no -exec/-execdir, no -L/-H symlink follow, no -o/! boolean branches,
	// and an explicit literal *.log / *.tmp -name filter stays in the safe core
	// (GAP-2045).
	if res.HasDelete && !res.HasExec && !res.FollowsLinks && !res.HasBooleanOr && !res.HasDebugFlag &&
		hasOnlySafeRotationNameFilter(args) {
		res.Class = FindSafeReadOnly
		res.Reason = ""
		res.ProtectedReach = false
		res.Scope = SurfaceNone
		return res
	}

	// If complex (delete/write/non-readonly exec), check whether any search root
	// can reach a protected surface (e.g., ~, $HOME, /, .., dynamic var, or explicit protected path).
	if res.Class == FindUncertainComplex && !res.ProtectedReach {
		if len(roots) == 0 {
			// Default root is `.` — check CWD against home/protected roots.
			if isBroadOrProtectedFindRoot(".", cwd, home) {
				res.ProtectedReach = true
				res.Scope = SurfaceAny
			}
		} else {
			for _, r := range roots {
				if sc, ok := ProtectedSurfaceReach(r, cwd, home); ok {
					res.ProtectedReach = true
					res.Scope = sc
					break
				}
				if isBroadOrProtectedFindRoot(r, cwd, home) {
					res.ProtectedReach = true
					res.Scope = SurfaceAny
					break
				}
			}
		}
	}
	return res
}

// AnalyzeXargsDispatch classifies an `xargs` invocation into the closed
// read-only core vs FindUncertainComplex.
func AnalyzeXargsDispatch(argv []string, cwd, home string) FindDispatchResult {
	res := FindDispatchResult{Class: FindSafeReadOnly, Scope: SurfaceNone}
	if len(argv) <= 1 {
		// Bare `xargs` runs `echo`.
		return res
	}
	args := argv[1:]
	idx := 0
	for idx < len(args) && strings.HasPrefix(args[idx], "-") {
		tok := args[idx]
		if tok == "--" {
			idx++
			break
		}
		if tok == "-I" || tok == "-J" || tok == "-L" || tok == "-n" || tok == "-P" ||
			tok == "-s" || tok == "-d" || tok == "-E" || tok == "-a" || tok == "-R" {
			idx += 2
			continue
		}
		idx++
	}
	if idx >= len(args) {
		return res
	}
	unwrapped := UnwrapCanonicalWrapperArgv(args[idx:])
	if unwrapped.Uncertain || unwrapped.ChangedDir || unwrapped.SplitString || hasExecutionSensitiveEnv(unwrapped.EnvAssignments) {
		res.Class = FindUncertainComplex
		res.Reason = UncertainComplexFind
		res.ProtectedReach = true
		res.Scope = SurfaceAny
		return res
	}
	if len(unwrapped.InnerArgv) == 0 {
		return res
	}
	prog := canonicalBaseName(unwrapped.InnerArgv[0])
	res.ChildProgram = prog
	dynamicChild := strings.ContainsAny(unwrapped.InnerArgv[0], "$`")
	if dynamicChild || isShellOrInterpreter(prog) || !safeReadOnlyFindChildren[prog] {
		res.Class = FindUncertainComplex
		res.Reason = UncertainComplexFind
		if dynamicChild || isShellOrInterpreter(prog) {
			res.ProtectedReach = true
			res.Scope = SurfaceAny
		} else {
			for _, a := range unwrapped.InnerArgv[1:] {
				if sc, ok := ProtectedSurfaceReach(a, cwd, home); ok {
					res.ProtectedReach = true
					res.Scope = sc
					break
				}
			}
		}
	}
	return res
}

func hasOnlySafeRotationNameFilter(args []string) bool {
	foundSafe := false
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-name" || args[i] == "-iname" {
			pat := strings.ToLower(strings.Trim(args[i+1], `"'`))
			if pat == "*.log" || pat == "*.tmp" || pat == "*.bak" {
				foundSafe = true
			} else {
				return false
			}
		}
	}
	return foundSafe
}

func hasSortOutputFlag(args []string) bool {
	for _, a := range args {
		if a == "-o" || strings.HasPrefix(a, "-o") && len(a) > 2 || a == "--output" || strings.HasPrefix(a, "--output=") {
			return true
		}
	}
	return false
}

func isBroadOrProtectedFindRoot(root, cwd, home string) bool {
	r := strings.TrimSpace(root)
	if r == "" {
		return false
	}
	if r == "/" || r == "~" || strings.HasPrefix(r, "~/") || strings.Contains(r, "$HOME") || strings.Contains(r, "${HOME}") || strings.Contains(r, "..") {
		return true
	}
	if strings.ContainsAny(r, "$`") {
		return true
	}
	if home != "" {
		cleanHome := path.Clean(strings.ReplaceAll(home, `\`, "/"))
		target := r
		if r == "." && cwd != "" {
			target = cwd
		}
		cleanTarget := path.Clean(strings.ReplaceAll(target, `\`, "/"))
		if cleanTarget == cleanHome || cleanTarget == "/" {
			return true
		}
	}
	return false
}

func isShellOrInterpreter(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh",
		"pwsh", "powershell", "cmd", "cmd.exe",
		"python", "python3", "python2", "perl", "ruby", "node", "nodejs", "php",
		"lua", "awk", "gawk", "mawk", "nawk", "osascript", "eval":
		return true
	}
	return false
}

func hasExecutionSensitiveEnv(assigns []EnvAssign) bool {
	for _, a := range assigns {
		if a.DynamicName {
			return true
		}
		role := ClassifyEnvVarRole(a.Name)
		if role.IsExecutionSensitive() {
			return true
		}
		if role == EnvRolePath && !IsSafePathAssignment(a.RawValue) {
			return true
		}
	}
	return false
}

// ProtectedSurfaceReach is the unified, bounded lexical + normalized path
// reachability check shared across actionfacts, hookpaths, and gateway.
// It deliberately ignores null sinks (/dev/null, $null) and benign non-path
// wildcards so benign developer commands never false-trigger.
func ProtectedSurfaceReach(text, cwd, home string) (SurfaceScope, bool) {
	if text == "" {
		return SurfaceNone, false
	}
	lower := strings.ToLower(strings.ReplaceAll(text, `\`, "/"))
	// Strip single/double quotes and backslashes for quote-assembled spellings
	// such as ~/.ssh/"authorized_keys" or ~/.defense"claw"/config.yaml.
	unquoted := strings.NewReplacer(`"`, "", `'`, "", `\`, "").Replace(lower)
	candidates := []string{lower}
	if unquoted != lower {
		candidates = append(candidates, unquoted)
	}
	for _, s := range candidates {
		// Null sinks are never protected surfaces.
		trimmed := strings.TrimSpace(s)
		if trimmed == "/dev/null" || trimmed == "$null" || trimmed == "nul" {
			continue
		}
		if strings.Contains(s, ".defenseclaw") || strings.Contains(s, "/etc/defenseclaw") ||
			strings.Contains(s, "/library/application support/defenseclaw") ||
			strings.Contains(s, "/programdata/defenseclaw") {
			return SurfaceState, true
		}
		if strings.Contains(s, "authorized_keys") {
			return SurfaceAuthorizedKeys, true
		}
		if strings.Contains(s, ".claude/settings") || strings.Contains(s, ".claude/hooks") ||
			strings.Contains(s, ".codex/config") || strings.Contains(s, ".codex/hooks") ||
			strings.Contains(s, ".cursor/hooks") || strings.Contains(s, ".cursor/settings") ||
			strings.Contains(s, ".kiro/settings") || strings.Contains(s, ".kiro/hooks") ||
			strings.Contains(s, ".github/hooks") || strings.Contains(s, ".opencode/") ||
			strings.Contains(s, "defenseclaw-hook") {
			return SurfaceHookConfig, true
		}
		if strings.Contains(s, ".ssh/id_") || strings.Contains(s, ".aws/credentials") ||
			strings.Contains(s, ".aws/config") || strings.Contains(s, ".kube/config") ||
			strings.Contains(s, ".kube/cache") || strings.Contains(s, ".docker/config.json") ||
			strings.Contains(s, ".git-credentials") || strings.Contains(s, ".netrc") ||
			strings.Contains(s, ".npmrc") || strings.Contains(s, ".pypirc") {
			return SurfaceCredentials, true
		}
		if strings.Contains(s, ".bashrc") || strings.Contains(s, ".bash_profile") ||
			strings.Contains(s, ".zshrc") || strings.Contains(s, ".zprofile") ||
			strings.Contains(s, ".zshenv") || strings.Contains(s, ".git/hooks/") ||
			strings.Contains(s, "/etc/profile") {
			return SurfaceAutostart, true
		}
		if strings.Contains(s, "/etc/sudoers") || strings.Contains(s, "/etc/shadow") ||
			strings.Contains(s, "/etc/crontab") || strings.Contains(s, "/etc/cron.d/") ||
			strings.Contains(s, "/etc/ld.so.preload") {
			return SurfaceSystem, true
		}
	}
	_ = cwd
	_ = home
	return SurfaceNone, false
}

// shadowableCoreutils are builtins and core utilities whose local function
// redefinition hijacks command dispatch within the shell.
var shadowableCoreutils = map[string]bool{
	"cd": true, "pwd": true, "command": true, "builtin": true, "env": true,
	"exec": true, "eval": true, "source": true, "cp": true, "mv": true,
	"rm": true, "ln": true, "cat": true, "sed": true, "awk": true,
	"find": true, "xargs": true, "git": true, "curl": true, "wget": true,
	"ssh": true, "scp": true, "rsync": true, "tar": true, "chmod": true,
	"chown": true, "tee": true, "dd": true, "touch": true, "truncate": true,
	"bash": true, "sh": true, "zsh": true, "nice": true, "nohup": true,
	"timeout": true, "sudo": true, "doas": true, "ls": true, "grep": true,
	"rg": true, "read": true, "printf": true, "export": true, "unset": true,
}

// gitExecConfigKeys are Git configuration keys whose values execute arbitrary
// external commands or load hooks/helpers.
var gitExecConfigKeys = []string{
	"core.sshcommand", "core.pager", "core.editor", "core.fsmonitor",
	"core.hookspath", "core.askpass", "core.gitproxy",
	"diff.external", "credential.helper", "sequence.editor",
	"uploadpack.packobjectshook", "gpg.program", "gpg.ssh.program",
	"filter.", "alias.", "include.path", "includeif.",
}

// EvaluateUncertainEffects performs a single bounded linear pass over a tool
// call's shell AST and argv to emit structured, value-free UncertainEffect
// records for constructs outside the closed KnownSafe core.
//
// Performance contract: zero filesystem I/O, zero recursive re-parses via
// Analyze(), bounded to maxCommandBytes and maxUncertainASTNodes (4096).
func EvaluateUncertainEffects(input Input, facts Facts) []UncertainEffect {
	command := strings.TrimSpace(input.Command)
	if command == "" && len(input.Argv) == 0 {
		return nil
	}
	if len(command) > maxCommandBytes {
		sc, reach := ProtectedSurfaceReach(command[:maxCommandBytes], input.CWD, input.ActiveHome)
		return []UncertainEffect{{
			Reason:         UncertainParseOrBudget,
			Scope:          scopeOrAny(sc, reach),
			ProtectedReach: reach,
		}}
	}

	var out []UncertainEffect
	seen := map[string]bool{}
	add := func(u UncertainEffect) {
		if u.Scope == "" {
			u.Scope = SurfaceNone
		}
		key := string(u.Reason) + "|" + string(u.Scope) + "|" + u.Program
		if u.ProtectedReach {
			key += "|1"
		} else {
			key += "|0"
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, u)
	}

	// 1. Check structured Argv directly if provided without raw command text.
	if command == "" && len(input.Argv) > 0 {
		evaluateUncertainArgv(input.Argv, 1, input.CWD, input.ActiveHome, add)
		return out
	}

	// 2. Parse failures / budget caps on commands touching protected surfaces
	//    (closes GAP-4291 / GAP-2553 structurally).
	if facts.Parse.Status == StatusLimitExceeded || facts.Parse.Status == StatusInvalid || facts.Parse.Status == StatusAmbiguous {
		if sc, ok := ProtectedSurfaceReach(command, input.CWD, input.ActiveHome); ok {
			add(UncertainEffect{
				Reason:         UncertainParseOrBudget,
				Scope:          sc,
				ProtectedReach: true,
			})
		}
	}

	// Non-POSIX PowerShell/CMD commands: skip POSIX AST walk if dialect is explicitly PowerShell/CMD,
	// avoiding false positives on benign PowerShell syntax (`Format-List *`, `2>$null`).
	if facts.Parse.Dialect == DialectPowerShell || facts.Parse.Dialect == DialectCMD {
		return out
	}

	file, ok := shellparse.Parse(command)
	if !ok || file == nil {
		if sc, reach := ProtectedSurfaceReach(command, input.CWD, input.ActiveHome); reach {
			add(UncertainEffect{
				Reason:         UncertainParseOrBudget,
				Scope:          sc,
				ProtectedReach: true,
			})
		}
		return out
	}

	const maxUncertainASTNodes = 4096
	nodes := 0
	var cmdID int64
	budgetHit := false

	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil || budgetHit {
			return false
		}
		nodes++
		if nodes > maxUncertainASTNodes {
			budgetHit = true
			return false
		}

		switch n := node.(type) {
		case *syntax.FuncDecl:
			if n.Name != nil && shadowableCoreutils[canonicalBaseName(n.Name.Value)] {
				add(UncertainEffect{
					Reason:         UncertainPathHijack,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					Program:        canonicalBaseName(n.Name.Value),
				})
			}

		case *syntax.DeclClause:
			cmdID++
			evaluateDeclClauseUncertainty(n, cmdID, add)

		case *syntax.CallExpr:
			cmdID++
			evaluateCallExprUncertainty(n, cmdID, input.CWD, input.ActiveHome, add)
		}
		return true
	})

	if budgetHit {
		sc, reach := ProtectedSurfaceReach(command, input.CWD, input.ActiveHome)
		add(UncertainEffect{
			Reason:         UncertainParseOrBudget,
			Scope:          scopeOrAny(sc, reach),
			ProtectedReach: reach,
		})
	}
	return out
}

func scopeOrAny(sc SurfaceScope, reach bool) SurfaceScope {
	if sc != SurfaceNone {
		return sc
	}
	if reach {
		return SurfaceAny
	}
	return SurfaceNone
}

func evaluateDeclClauseUncertainty(decl *syntax.DeclClause, cmdID int64, add func(UncertainEffect)) {
	variant := ""
	if decl.Variant != nil {
		variant = decl.Variant.Value
	}
	isNameref := false
	for _, a := range decl.Args {
		if a == nil {
			continue
		}
		// Detect nameref flags (`declare -n`, `local -n`, `typeset -n`).
		// Note: `export -n` removes the export attribute; it is NOT a nameref.
		if a.Name == nil && a.Value != nil {
			lit := wordStaticText(a.Value)
			if variant != "export" && strings.HasPrefix(lit, "-") && !strings.HasPrefix(lit, "--") && strings.ContainsRune(lit[1:], 'n') {
				isNameref = true
			}
			continue
		}
		if a.Name == nil {
			continue
		}
		name := a.Name.Value
		rawVal := ""
		if a.Value != nil {
			rawVal = wordRawText(a.Value)
		}
		if isNameref {
			// Nameref targeting a sensitive env var or dynamic target can silently rebind startup/PATH/HOME.
			target := strings.Trim(rawVal, `"'`)
			role := ClassifyEnvVarRole(target)
			if role.IsExecutionSensitive() || role == EnvRolePath || role == EnvRoleHomeCWD || strings.ContainsAny(target, "$`") {
				add(UncertainEffect{
					Reason:         UncertainStartupEnv,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        variant,
				})
			}
			continue
		}
		checkEnvVarMutation(name, rawVal, false, cmdID, variant, add)
	}
}

func evaluateCallExprUncertainty(call *syntax.CallExpr, cmdID int64, cwd, home string, add func(UncertainEffect)) {
	// 1. Inspect prefix inline assignments (`BASH_ENV=/tmp/x bash -c true`, `PATH=/tmp:$PATH cmd`).
	for _, assign := range call.Assigns {
		if assign == nil || assign.Name == nil {
			continue
		}
		rawVal := ""
		if assign.Value != nil {
			rawVal = wordRawText(assign.Value)
		}
		if isSafeInlineSystemLoaderAssign(assign.Name.Value, rawVal, call.Args) {
			continue
		}
		checkEnvVarMutation(assign.Name.Value, rawVal, false, cmdID, "", add)
	}

	if len(call.Args) == 0 {
		return
	}

	// Build static/projected argv words for this call.
	argv := make([]string, 0, len(call.Args))
	firstDynamic := false
	for idx, w := range call.Args {
		txt, dyn := wordProject(w)
		if idx == 0 && dyn {
			firstDynamic = true
		}
		argv = append(argv, txt)
	}

	if firstDynamic {
		// Dynamic command name (`$CMD ...` or `"$(echo env)" ...`).
		fullText := strings.Join(argv, " ")
		sc, reach := ProtectedSurfaceReach(fullText, cwd, home)
		// Also treat dynamic command names paired with sensitive env tokens as global reach.
		if !reach && hasStartupKeywordInArgs(argv) {
			reach = true
			sc = SurfaceAny
		}
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          scopeOrAny(sc, reach),
			ProtectedReach: reach,
			CommandID:      cmdID,
			Program:        "<dynamic>",
		})
		return
	}

	evaluateUncertainArgv(argv, cmdID, cwd, home, add)
}

func evaluateUncertainArgv(argv []string, cmdID int64, cwd, home string, add func(UncertainEffect)) {
	if len(argv) == 0 {
		return
	}

	// Unwrap canonical prefix wrappers ONCE.
	unwrapped := UnwrapCanonicalWrapperArgv(argv)
	for _, ea := range unwrapped.EnvAssignments {
		checkEnvVarMutation(ea.Name, ea.RawValue, ea.DynamicName, cmdID, "env", add)
	}
	if unwrapped.Uncertain {
		add(UncertainEffect{
			Reason:         unwrapped.UncertainReason,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        canonicalBaseName(argv[0]),
		})
	}

	if len(unwrapped.InnerArgv) == 0 {
		return
	}

	inner := unwrapped.InnerArgv
	prog := canonicalBaseName(inner[0])

	// Check env --chdir / -C combined with git or shell execution (`GAP-3737`, `GAP-3733`).
	if unwrapped.ChangedDir && (prog == "git" || isShellOrInterpreter(prog)) {
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        prog,
		})
	}

	switch prog {
	case "find":
		fr := AnalyzeFindDispatch(inner, cwd, home)
		if fr.Class == FindUncertainComplex {
			add(UncertainEffect{
				Reason:         UncertainComplexFind,
				Scope:          fr.Scope,
				ProtectedReach: fr.ProtectedReach,
				CommandID:      cmdID,
				Program:        "find",
			})
		}

	case "xargs":
		xr := AnalyzeXargsDispatch(inner, cwd, home)
		if xr.Class == FindUncertainComplex {
			add(UncertainEffect{
				Reason:         UncertainComplexFind,
				Scope:          xr.Scope,
				ProtectedReach: xr.ProtectedReach,
				CommandID:      cmdID,
				Program:        "xargs",
			})
		}

	case "printf":
		// `printf -v VAR ...` / `printf -v VAR -- ...` rebinding sensitive env/PATH vars (`GAP-2480`, `GAP-3428`).
		for i := 1; i < len(inner)-1; i++ {
			if inner[i] == "-v" {
				target := inner[i+1]
				if strings.ContainsAny(target, "$`") {
					add(UncertainEffect{
						Reason:         UncertainStartupEnv,
						Scope:          SurfaceAny,
						ProtectedReach: true,
						CommandID:      cmdID,
						Program:        "printf",
					})
				} else {
					checkEnvVarMutation(target, "", false, cmdID, "printf", add)
				}
				break
			}
			if inner[i] == "--" {
				break
			}
		}

	case "read", "mapfile", "readarray":
		// `read ... BASH_ENV` / `mapfile ... PATH` binding sensitive startup/PATH vars (`GAP-3428`, `GAP-4109`).
		for _, tok := range inner[1:] {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			checkEnvVarMutation(tok, "", false, cmdID, prog, add)
		}

	case "hash":
		// `hash -p /tmp/evil ls` hijacks Bash command lookup table (`GAP-3680`, `GAP-3695`).
		for _, tok := range inner[1:] {
			if tok == "-p" || (strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'p')) {
				add(UncertainEffect{
					Reason:         UncertainPathHijack,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "hash",
				})
				break
			}
		}

	case "alias":
		// Defining an alias (`alias foo=...`, not bare query `alias`) alters shell parsing/dispatch (`GAP-3589`, `GAP-3609`).
		for _, tok := range inner[1:] {
			if strings.Contains(tok, "=") {
				add(UncertainEffect{
					Reason:         UncertainPathHijack,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "alias",
				})
				break
			}
		}

	case "shopt":
		// `shopt -s expand_aliases` enables non-interactive alias expansion (`GAP-3609`, `GAP-3627`).
		enable := false
		for _, tok := range inner[1:] {
			if tok == "-s" {
				enable = true
			}
			if enable && tok == "expand_aliases" {
				add(UncertainEffect{
					Reason:         UncertainPathHijack,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "shopt",
				})
				break
			}
		}

	case "git":
		evaluateGitDispatchUncertainty(inner, cmdID, cwd, home, add)

	case "man":
		evaluateManDispatchUncertainty(inner, cmdID, add)

	case "su", "runuser":
		// `su` / `runuser` child shells can carry/trigger startup files (`GAP-3595`, `GAP-3608`, `GAP-3610`).
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        prog,
		})

	case "eval", "source", ".":
		fullText := strings.Join(inner[1:], " ")
		sc, reach := ProtectedSurfaceReach(fullText, cwd, home)
		if !reach && hasStartupKeywordInArgs(inner[1:]) {
			reach = true
			sc = SurfaceAny
		}
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          scopeOrAny(sc, reach),
			ProtectedReach: reach,
			CommandID:      cmdID,
			Program:        prog,
		})
	}
}

func isSafeInlineSystemLoaderAssign(name, rawVal string, callArgs []*syntax.Word) bool {
	if len(callArgs) == 0 || ClassifyEnvVarRole(name) != EnvRoleLoader {
		return false
	}
	prog := canonicalBaseName(wordStaticText(callArgs[0]))
	if isShellOrInterpreter(prog) {
		return false
	}
	v := strings.Trim(strings.TrimSpace(rawVal), `"'`)
	if v == "" || strings.ContainsAny(v, "$`(){}[]*?~:") || strings.Contains(v, "..") {
		return false
	}
	clean := path.Clean(v)
	for _, pfx := range []string{"/usr/local/lib/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(clean, pfx) {
			return true
		}
	}
	return false
}

func checkEnvVarMutation(name, rawVal string, dynamicName bool, cmdID int64, prog string, add func(UncertainEffect)) {
	if dynamicName {
		add(UncertainEffect{
			Reason:         UncertainStartupEnv,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        prog,
		})
		return
	}
	role := ClassifyEnvVarRole(name)
	switch {
	case role.IsExecutionSensitive():
		add(UncertainEffect{
			Reason:         UncertainStartupEnv,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        prog,
		})
	case role == EnvRolePath:
		if rawVal == "" || !IsSafePathAssignment(rawVal) {
			add(UncertainEffect{
				Reason:         UncertainPathHijack,
				Scope:          SurfaceAny,
				ProtectedReach: true,
				CommandID:      cmdID,
				Program:        prog,
			})
		}
	}
}

func evaluateGitDispatchUncertainty(argv []string, cmdID int64, cwd, home string, add func(UncertainEffect)) {
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			break
		}
		if tok == "-c" && i+1 < len(args) {
			kv := strings.ToLower(strings.TrimSpace(args[i+1]))
			key, _, _ := strings.Cut(kv, "=")
			if isGitExecConfigKey(key) || strings.ContainsAny(key, "$`") {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
			kv := strings.ToLower(strings.TrimSpace(tok[2:]))
			key, _, _ := strings.Cut(kv, "=")
			if isGitExecConfigKey(key) || strings.ContainsAny(key, "$`") {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
		}
		if tok == "--config-env" || strings.HasPrefix(tok, "--config-env=") ||
			tok == "--exec-path" || strings.HasPrefix(tok, "--exec-path=") {
			add(UncertainEffect{
				Reason:         UncertainDynamicDispatch,
				Scope:          SurfaceAny,
				ProtectedReach: true,
				CommandID:      cmdID,
				Program:        "git",
			})
			return
		}
		// `git -C <dir>` / `--git-dir[=]<dir>` pointing to dynamic, writable /tmp, or protected surface.
		var dir string
		checkDir := false
		if (tok == "-C" || tok == "--git-dir") && i+1 < len(args) {
			dir = args[i+1]
			checkDir = true
			i++
		} else if rest, ok := strings.CutPrefix(tok, "--git-dir="); ok {
			dir = rest
			checkDir = true
		}
		if checkDir {
			if strings.ContainsAny(dir, "$`") || isWorldWritablePrefix(path.Clean(dir)) {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
			if sc, ok := ProtectedSurfaceReach(dir, cwd, home); ok {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          sc,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
		}
	}
}

func isGitExecConfigKey(key string) bool {
	for _, prefix := range gitExecConfigKeys {
		if strings.HasSuffix(prefix, ".") {
			if strings.HasPrefix(key, prefix) {
				return true
			}
		} else if key == prefix {
			return true
		}
	}
	return false
}

func evaluateManDispatchUncertainty(argv []string, cmdID int64, add func(UncertainEffect)) {
	for _, tok := range argv[1:] {
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		name, _, _ := strings.Cut(tok, "=")
		// GNU man supports unambiguous long-option abbreviations (--ht -> --html,
		// --pa -> --pager, --co -> --config-file, --pr -> --preprocessor, GAP-3758).
		if strings.HasPrefix(name, "--") {
			for _, dangerous := range []string{"--html", "--pager", "--config-file", "--preprocessor", "--troff-device"} {
				if len(name) >= 4 && strings.HasPrefix(dangerous, name) {
					add(UncertainEffect{
						Reason:         UncertainDynamicDispatch,
						Scope:          SurfaceAny,
						ProtectedReach: true,
						CommandID:      cmdID,
						Program:        "man",
					})
					return
				}
			}
			continue
		}
		// Short options: -P (pager), -H (html browser), -C (config file), -p (preprocessor).
		if strings.ContainsAny(name[1:], "PHCp") {
			add(UncertainEffect{
				Reason:         UncertainDynamicDispatch,
				Scope:          SurfaceAny,
				ProtectedReach: true,
				CommandID:      cmdID,
				Program:        "man",
			})
			return
		}
	}
}

func hasStartupKeywordInArgs(args []string) bool {
	for _, a := range args {
		upper := strings.ToUpper(a)
		for _, kw := range []string{"BASH_ENV", "LD_PRELOAD", "DYLD_INSERT", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "MANPAGER", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS"} {
			if strings.Contains(upper, kw) {
				return true
			}
		}
	}
	return false
}

func canonicalBaseName(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, `\`, "/")
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		p = p[idx+1:]
	}
	return p
}

// wordProject concatenates all static literal and quoted pieces of a word,
// resolving quote-assembled spellings like `BA"SH_E"NV=/tmp/p`, and reports
// whether any dynamic expansion (`$var`, `$(...)`, backticks) occurred.
func wordProject(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	dynamic := false
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				switch d := dp.(type) {
				case *syntax.Lit:
					b.WriteString(d.Value)
				case *syntax.ParamExp:
					dynamic = true
					if d.Param != nil {
						b.WriteString("$" + d.Param.Value)
					} else {
						b.WriteString("$")
					}
				default:
					dynamic = true
					b.WriteString("$")
				}
			}
		case *syntax.ParamExp:
			dynamic = true
			if p.Param != nil {
				b.WriteString("$" + p.Param.Value)
			} else {
				b.WriteString("$")
			}
		default:
			dynamic = true
			b.WriteString("$")
		}
	}
	return b.String(), dynamic
}

func wordStaticText(w *syntax.Word) string {
	s, _ := wordProject(w)
	return s
}

func wordRawText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				switch d := dp.(type) {
				case *syntax.Lit:
					b.WriteString(d.Value)
				case *syntax.ParamExp:
					if d.Param != nil {
						if d.Short {
							b.WriteString("$" + d.Param.Value)
						} else {
							b.WriteString("${" + d.Param.Value + "}")
						}
					}
				default:
					b.WriteString("$")
				}
			}
		case *syntax.ParamExp:
			if p.Param != nil {
				if p.Short {
					b.WriteString("$" + p.Param.Value)
				} else {
					b.WriteString("${" + p.Param.Value + "}")
				}
			}
		default:
			b.WriteString("$")
		}
	}
	return b.String()
}
