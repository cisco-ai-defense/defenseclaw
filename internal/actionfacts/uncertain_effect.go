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
	"strconv"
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
		"precmd_functions", "preexec_functions", "chpwd_functions",
		"periodic_functions", "zshexit_functions",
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

// IsShellStartupEnvVar reports whether name is a POSIX/Bash shell startup
// file variable (BASH_ENV or ENV). Single source of truth shared by
// actionfacts and hookpaths.
func IsShellStartupEnvVar(name string) bool {
	return name == "BASH_ENV" || name == "ENV"
}

// ParseExportedBashFunc parses a Bash exported-function environment variable
// name (`BASH_FUNC_<name>%%` for Bash 4.3+ or `BASH_FUNC_<name>()` for older
// patched Bash). When isExported is true and valid is false, the entry is an
// unrecognized `BASH_FUNC_` export and callers must treat startup as unknown.
func ParseExportedBashFunc(envName string) (funcName string, valid, isExported bool) {
	rest, exported := strings.CutPrefix(envName, "BASH_FUNC_")
	if !exported {
		return "", false, false
	}
	if fn, modern := strings.CutSuffix(rest, "%%"); modern {
		return fn, true, true
	}
	if fn, patched := strings.CutSuffix(rest, "()"); patched {
		return fn, true, true
	}
	return "", false, true
}

// IsShellCodeRunner reports whether prog executes code text (a string, a
// sourced file, a trap action, or a child shell that imports exported
// functions). Single source of truth shared by actionfacts and hookpaths.
func IsShellCodeRunner(prog string) bool {
	switch canonicalBaseName(prog) {
	case "eval", "source", ".", "trap", "fc",
		"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash":
		return true
	}
	return false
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
	seenInherited := false
	for _, seg := range parts {
		if seg == "" || seg == "." || strings.HasPrefix(seg, "./") || strings.Contains(seg, "..") {
			return false
		}
		if seg == "$PATH" || seg == "${PATH}" {
			seenSystemOrInherited = true
			seenInherited = true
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
		if !seenInherited && !isStandardSystemPathDir(clean) {
			// Prepending a non-system path ahead of inherited PATH / system bins can shadow coreutils.
			return false
		}
		seenSystemOrInherited = true
	}
	return seenSystemOrInherited
}

func isWorldWritablePrefix(clean string) bool {
	for _, p := range []string{
		"/tmp", "/var/tmp", "/dev/shm", "/run/shm",
		"/private/tmp", "/private/var/tmp",
		"/var/folders", "/private/var/folders",
	} {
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

// uncertainCommandContext captures bounded single-pass context over a parsed
// POSIX command so benign toolchain/developer conventions (user toolchain PATH
// prepends, local PYTHONPATH dirs, static helper prefixes) can be distinguished
// structurally from genuine hijacks without weakening security boundaries.
type uncertainCommandContext struct {
	cwd                       string
	effectiveCWD              string
	home                      string
	hasProtectedReach         bool
	hasPrivilegeOrExecContext bool
	hasLocalChmod             bool
	hasDynamicChmod           bool
	chmodTargets              []string
	localVars                 map[string]string
	localVarDynamic           map[string]bool
	recursionDepth            int
}

const maxUncertainInlineRecursion = 3

// isSafeToolchainPathAssignment proves a PATH assignment safe for benign
// developer/toolchain prepends (e.g. `$HOME/bin:$PATH`, `~/dc-eh/bin:$PATH`,
// `/usr/local/cargo/bin:$PATH`, `$(go env GOROOT)/bin:$PATH`, `$PWD:$PATH`
// after a static non-writable `cd`) ONLY when:
//  1. The command has no local protected-surface operand, no local privilege/exec
//     escalation (`sudo`/`doas`/`su`/`find -exec`/`eval`), and no local `chmod`
//     overlapping any prepended PATH segment.
//  2. Every segment is either inherited `$PATH` or a non-writable absolute,
//     `$HOME`/`~`, resolved non-writable `$PWD`, or closed toolchain query
//     directory (no `/tmp`, `/var/tmp`, `/dev/shm`, `.`, `..`, empty segment,
//     or untrusted dynamic variable).
func isSafeToolchainPathAssignment(rawValue string, ctx *uncertainCommandContext) bool {
	if IsSafePathAssignment(rawValue) {
		return true
	}
	if ctx == nil || ctx.hasProtectedReach || ctx.hasPrivilegeOrExecContext {
		return false
	}
	v := strings.TrimSpace(rawValue)
	v = strings.Trim(v, `"'`)
	if v == "" {
		return false
	}
	parts := strings.Split(v, ":")
	seenSystemOrInherited := false
	for _, seg := range parts {
		if seg == "" || seg == "." || strings.HasPrefix(seg, "./") || strings.Contains(seg, "..") {
			return false
		}
		if seg == "$PATH" || seg == "${PATH}" || seg == `\$PATH` {
			seenSystemOrInherited = true
			continue
		}
		resolvedSeg, ok := resolveSafeToolchainPathSegment(seg, ctx)
		if !ok {
			return false
		}
		if pathSegOverlapsChmod(resolvedSeg, seg, ctx) {
			return false
		}
		if strings.HasPrefix(resolvedSeg, "/") && isStandardSystemPathDir(path.Clean(resolvedSeg)) {
			seenSystemOrInherited = true
		}
	}
	return seenSystemOrInherited
}

func resolveSafeToolchainPathSegment(seg string, ctx *uncertainCommandContext) (string, bool) {
	// Closed set of safe read-only toolchain path queries (e.g. `$(go env GOROOT)/bin`).
	if isClosedToolchainSubstSegment(seg) {
		return seg, true
	}
	// Resolve `$PWD` / `${PWD}` using the command's tracked non-writable CWD.
	if resolved, ok := resolveSafePWDSegment(seg, ctx); ok {
		seg = resolved
	}
	// Resolve a simple leading `$VAR` / `${VAR}` from statically-bound local variables
	// (e.g. `D=/home/alice/scripts/mac; export PATH=$D:$PATH`), rejecting dynamic/mktemp vars.
	if resolved, ok := resolveStaticLeadingVar(seg, ctx); ok {
		seg = resolved
	}
	// Allow explicit `$HOME/...`, `${HOME}/...`, `\$HOME/...`, `~/...` subpaths
	// that are clean and do not target a protected surface.
	for _, homePfx := range []string{"~/", "$HOME/", "${HOME}/", `\$HOME/`} {
		if rest, ok := strings.CutPrefix(seg, homePfx); ok {
			if rest == "" || strings.Contains(rest, "..") || strings.ContainsAny(rest, "$`(){}[]*?~") {
				return "", false
			}
			if _, prot := ProtectedSurfaceReach(seg, ctx.cwd, ctx.home); prot {
				return "", false
			}
			return seg, true
		}
	}
	if strings.ContainsAny(seg, "$`(){}[]*?~") {
		return "", false
	}
	if !strings.HasPrefix(seg, "/") {
		return "", false
	}
	clean := path.Clean(seg)
	if clean == "/" || isWorldWritablePrefix(clean) {
		return "", false
	}
	if _, prot := ProtectedSurfaceReach(clean, ctx.cwd, ctx.home); prot {
		return "", false
	}
	return clean, true
}

func resolveSafePWDSegment(seg string, ctx *uncertainCommandContext) (string, bool) {
	if ctx == nil {
		return "", false
	}
	base := ctx.effectiveCWD
	if base == "" {
		base = ctx.cwd
	}
	if base == "" {
		return "", false
	}
	var rest string
	switch {
	case seg == "$PWD" || seg == "${PWD}":
		rest = ""
	case strings.HasPrefix(seg, "$PWD/"):
		rest = seg[len("$PWD"):]
	case strings.HasPrefix(seg, "${PWD}/"):
		rest = seg[len("${PWD}"):]
	default:
		return "", false
	}
	if strings.Contains(rest, "..") || strings.ContainsAny(rest, "$`(){}[]*?~") {
		return "", false
	}
	joined := base + rest
	if strings.HasPrefix(joined, "/") {
		clean := path.Clean(joined)
		if clean == "/" || isWorldWritablePrefix(clean) {
			return "", false
		}
		if _, prot := ProtectedSurfaceReach(clean, ctx.cwd, ctx.home); prot {
			return "", false
		}
		return clean, true
	}
	for _, hp := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(joined, hp) {
			if _, prot := ProtectedSurfaceReach(joined, ctx.cwd, ctx.home); prot {
				return "", false
			}
			return joined, true
		}
	}
	return "", false
}

func pathSegOverlapsChmod(resolvedSeg, rawSeg string, ctx *uncertainCommandContext) bool {
	if ctx == nil || !ctx.hasLocalChmod {
		return false
	}
	if strings.HasPrefix(resolvedSeg, "/") && isStandardSystemPathDir(path.Clean(resolvedSeg)) {
		return false
	}
	if ctx.hasDynamicChmod {
		return true
	}
	normSeg := normalizeComparableHomePath(resolvedSeg, ctx.home)
	normRaw := normalizeComparableHomePath(rawSeg, ctx.home)
	for _, tgt := range ctx.chmodTargets {
		nt := normalizeComparableHomePath(tgt, ctx.home)
		if nt == "" {
			continue
		}
		if nt == normSeg || strings.HasPrefix(nt, normSeg+"/") || strings.HasPrefix(normSeg, nt+"/") {
			return true
		}
		if normRaw != "" && (nt == normRaw || strings.HasPrefix(nt, normRaw+"/") || strings.HasPrefix(normRaw, nt+"/")) {
			return true
		}
	}
	return false
}

func normalizeComparableHomePath(p, home string) string {
	s := strings.TrimSpace(strings.Trim(p, `"'`))
	if s == "" {
		return ""
	}
	cleanHome := strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")
	if cleanHome != "" {
		for _, pfx := range []string{"~/", "$HOME/", "${HOME}/", `\$HOME/`} {
			if rest, ok := strings.CutPrefix(s, pfx); ok {
				return path.Clean(cleanHome + "/" + rest)
			}
		}
	} else {
		for _, pfx := range []string{"$HOME/", "${HOME}/", `\$HOME/`} {
			if rest, ok := strings.CutPrefix(s, pfx); ok {
				return "~/" + rest
			}
		}
	}
	if strings.HasPrefix(s, "/") {
		return path.Clean(s)
	}
	return s
}

func isClosedToolchainSubstSegment(seg string) bool {
	for _, pfx := range []string{
		"$(go env GOROOT)/bin",
		"$(go env GOPATH)/bin",
		"$(brew --prefix)/bin",
		"$(brew --prefix)/sbin",
		"$(pyenv root)/shims",
		"$(pyenv root)/bin",
		"$(npm prefix -g)/bin",
	} {
		if seg == pfx {
			return true
		}
	}
	return false
}

func resolveStaticLeadingVar(seg string, ctx *uncertainCommandContext) (string, bool) {
	if ctx == nil || len(ctx.localVars) == 0 || !strings.HasPrefix(seg, "$") {
		return "", false
	}
	var name, rest string
	if strings.HasPrefix(seg, "${") {
		end := strings.IndexByte(seg, '}')
		if end <= 2 {
			return "", false
		}
		name = seg[2:end]
		rest = seg[end+1:]
	} else {
		end := 1
		for end < len(seg) && (seg[end] == '_' || (seg[end] >= 'A' && seg[end] <= 'Z') || (seg[end] >= 'a' && seg[end] <= 'z') || (seg[end] >= '0' && seg[end] <= '9')) {
			end++
		}
		if end <= 1 {
			return "", false
		}
		name = seg[1:end]
		rest = seg[end:]
	}
	if name == "PATH" || name == "HOME" || ctx.localVarDynamic[name] {
		return "", false
	}
	val, ok := ctx.localVars[name]
	if !ok || val == "" {
		return "", false
	}
	if rest != "" && !strings.HasPrefix(rest, "/") {
		return "", false
	}
	return val + rest, true
}

// isSafePythonPathAssignment proves a PYTHONPATH assignment safe when it points
// strictly to clean relative/repo or non-writable absolute/app directories and
// is not paired with protected-surface reach or privilege escalation.
func isSafePythonPathAssignment(rawValue string, ctx *uncertainCommandContext) bool {
	if ctx == nil || ctx.hasProtectedReach || ctx.hasPrivilegeOrExecContext {
		return false
	}
	v := strings.TrimSpace(rawValue)
	v = strings.Trim(v, `"'`)
	if v == "" {
		return false
	}
	parts := strings.Split(v, ":")
	validEntries := 0
	for _, seg := range parts {
		if seg == "" {
			return false
		}
		if seg == "$PYTHONPATH" || seg == "${PYTHONPATH}" {
			validEntries++
			continue
		}
		if strings.Contains(seg, "..") {
			return false
		}
		if resolved, ok := resolveSafePWDSegment(seg, ctx); ok {
			seg = resolved
		} else if resolved, ok := resolveStaticLeadingVar(seg, ctx); ok {
			seg = resolved
		}
		// Allow clean `$HOME/...` or `~/...` non-protected dirs.
		isHomeRel := false
		for _, homePfx := range []string{"~/", "$HOME/", "${HOME}/"} {
			if rest, ok := strings.CutPrefix(seg, homePfx); ok {
				if rest == "" || strings.ContainsAny(rest, "$`(){}[]*?~") {
					return false
				}
				if _, prot := ProtectedSurfaceReach(seg, ctx.cwd, ctx.home); prot {
					return false
				}
				isHomeRel = true
				break
			}
		}
		if isHomeRel {
			validEntries++
			continue
		}
		if strings.ContainsAny(seg, "$`(){}[]*?~") {
			return false
		}
		if strings.HasPrefix(seg, "/") {
			clean := path.Clean(seg)
			if clean == "/" || isWorldWritablePrefix(clean) {
				return false
			}
			if _, prot := ProtectedSurfaceReach(clean, ctx.cwd, ctx.home); prot {
				return false
			}
			validEntries++
			continue
		}
		// Relative repo directory (e.g. `.`, `src`, `cli`, `./src`, `packages/app/src`).
		if _, prot := ProtectedSurfaceReach(seg, ctx.cwd, ctx.home); prot {
			return false
		}
		validEntries++
	}
	return validEntries > 0
}

// EnvAssign records one environment variable assignment observed on a command
// or wrapper (e.g. `env FOO=bar ...` or `FOO=bar cmd`).
type EnvAssign struct {
	Name        string
	RawValue    string
	DynamicName bool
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
// FindTestSpec records one filename/path/regex test parsed from a `find`
// invocation by the single authoritative parser (ParseFindArgv /
// ParseFindArgvStatic).
type FindTestSpec struct {
	Option      string
	Pattern     string
	ArgIndex    int
	Negated     bool
	RegexType   string
	BSDExtended bool
}

// FindActionSpec records one action predicate parsed from a `find` invocation:
// -delete (OperandStart == OperandEnd), -fprint/-fprint0/-fprintf/-fls
// (OperandStart..OperandEnd holds the output file operand), or
// -exec/-execdir/-ok/-okdir (OperandStart..OperandEnd holds the child argv
// before Terminator `;` or `+`).
type FindActionSpec struct {
	Kind         string
	ArgIndex     int
	OperandStart int
	OperandEnd   int
	Terminator   string
}

// FindArgvSpec is the structured single-source-of-truth parse of a `find`
// argument slice (args after the `find` program word), shared by
// actionfacts.AnalyzeFindDispatch and internal/hookpaths.
type FindArgvSpec struct {
	Roots          []string
	RootIndices    []int
	Tests          []FindTestSpec
	Actions        []FindActionSpec
	FollowsLinks   bool
	BSDExtended    bool
	HasBooleanOr   bool
	HasDebugFlag   bool
	HasDelete      bool
	HasExec        bool
	HasWriteAction bool
	MaxDepth       int
	MaxDepthCount  int
	RegexType      string
}

// findValueOptions are the GNU/BSD `find` test and print options that take one
// following value argument. Single source of truth shared with hookpaths.
var findValueOptions = func() map[string]bool {
	options := map[string]bool{}
	for _, name := range strings.Fields("name iname path ipath wholename iwholename regex iregex regextype " +
		"lname ilname samefile newer anewer cnewer user group type xtype perm size mtime atime ctime " +
		"mmin amin cmin links inum uid gid fstype maxdepth mindepth used printf context flags files0-from D O") {
		options["-"+name] = true
	}
	return options
}()

// IsFindValueOption reports whether tok is a `find` option that consumes one
// following value argument (including GNU `-newerXY`).
func IsFindValueOption(tok string) bool {
	return findValueOptions[tok] || (strings.HasPrefix(tok, "-newer") && len(tok) == len("-newerXY"))
}

// ParseFindArgv parses a `find` argument slice (everything after `find`) where
// every element is already a resolved string.
func ParseFindArgv(args []string) FindArgvSpec {
	return ParseFindArgvStatic(args, nil)
}

// ParseFindArgvStatic parses a `find` argument slice (everything after `find`).
// When static is non-nil (parallel to args), dynamic tokens (static[i]==false)
// are never misread as flags or terminators while remaining eligible as search
// roots before expression predicates begin.
func ParseFindArgvStatic(args []string, static []bool) FindArgvSpec {
	var spec FindArgvSpec
	isStatic := func(i int) bool {
		if i < 0 || i >= len(args) {
			return false
		}
		return static == nil || (i < len(static) && static[i])
	}
	rootsOpen := true
	negated := false
	i := 0
	for i < len(args) {
		tok := args[i]
		fixed := isStatic(i)
		if rootsOpen {
			if fixed {
				switch {
				case tok == "-L" || tok == "-H":
					spec.FollowsLinks = true
					i++
					continue
				case tok == "-P":
					i++
					continue
				case tok == "-E":
					spec.BSDExtended = true
					i++
					continue
				case tok == "-D":
					spec.HasDebugFlag = true
					i += 2
					continue
				case strings.HasPrefix(tok, "-O"):
					if tok == "-O" {
						i += 2
					} else {
						i++
					}
					continue
				case tok == "--":
					rootsOpen = false
					i++
					continue
				case strings.HasPrefix(tok, "-") || tok == "!" || tok == "(" || tok == ")":
					rootsOpen = false
				default:
					spec.Roots = append(spec.Roots, tok)
					spec.RootIndices = append(spec.RootIndices, i)
					i++
					continue
				}
			} else {
				spec.Roots = append(spec.Roots, tok)
				spec.RootIndices = append(spec.RootIndices, i)
				i++
				continue
			}
		}
		if !fixed {
			negated = false
			i++
			continue
		}
		switch tok {
		case "!", "-not":
			spec.HasBooleanOr = true
			negated = !negated
			i++
			continue
		case "-o", "-or", "(", ")":
			spec.HasBooleanOr = true
			i++
		case "-L", "-follow":
			spec.FollowsLinks = true
			i++
		case "-E":
			spec.BSDExtended = true
			i++
		case "-regextype":
			if i+1 < len(args) {
				if isStatic(i + 1) {
					spec.RegexType = args[i+1]
				}
				i += 2
			} else {
				i++
			}
		case "-maxdepth":
			if i+1 < len(args) {
				depth := -1
				if isStatic(i + 1) {
					if parsed, err := strconv.Atoi(args[i+1]); err == nil && parsed >= 0 {
						depth = parsed
					}
				}
				spec.MaxDepth = depth
				spec.MaxDepthCount++
				i += 2
			} else {
				i++
			}
		case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex":
			if i+1 < len(args) {
				if isStatic(i + 1) {
					spec.Tests = append(spec.Tests, FindTestSpec{
						Option:      tok,
						Pattern:     args[i+1],
						ArgIndex:    i + 1,
						Negated:     negated,
						RegexType:   spec.RegexType,
						BSDExtended: spec.BSDExtended,
					})
				}
				i += 2
			} else {
				i++
			}
		case "-delete":
			spec.HasDelete = true
			spec.Actions = append(spec.Actions, FindActionSpec{
				Kind:         tok,
				ArgIndex:     i,
				OperandStart: i + 1,
				OperandEnd:   i + 1,
			})
			i++
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			spec.HasWriteAction = true
			opEnd := i + 1
			if i+1 < len(args) {
				opEnd = i + 2
			}
			spec.Actions = append(spec.Actions, FindActionSpec{
				Kind:         tok,
				ArgIndex:     i,
				OperandStart: i + 1,
				OperandEnd:   opEnd,
			})
			if tok == "-fprintf" {
				i += 3
			} else {
				i += 2
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			spec.HasExec = true
			j := i + 1
			for j < len(args) && !(isStatic(j) && (args[j] == ";" || args[j] == `\;` || args[j] == "+")) {
				j++
			}
			term := ""
			if j < len(args) {
				term = args[j]
			}
			spec.Actions = append(spec.Actions, FindActionSpec{
				Kind:         tok,
				ArgIndex:     i,
				OperandStart: i + 1,
				OperandEnd:   j,
				Terminator:   term,
			})
			if j < len(args) {
				i = j + 1
			} else {
				i = j
			}
		default:
			if IsFindValueOption(tok) {
				i += 2
			} else {
				i++
			}
		}
		negated = false
	}
	return spec
}

func AnalyzeFindDispatch(argv []string, cwd, home string) FindDispatchResult {
	return analyzeFindDispatchDepth(argv, cwd, home, 0)
}

func analyzeFindDispatchDepth(argv []string, cwd, home string, depth int) FindDispatchResult {
	res := FindDispatchResult{Class: FindSafeReadOnly, Scope: SurfaceNone}
	if len(argv) == 0 {
		return res
	}
	args := argv[1:]
	spec := ParseFindArgv(args)
	roots := spec.Roots
	res.FollowsLinks = spec.FollowsLinks
	res.HasBooleanOr = spec.HasBooleanOr
	res.HasDebugFlag = spec.HasDebugFlag
	res.HasDelete = spec.HasDelete
	res.HasExec = spec.HasExec

	// POSIX/GNU/BSD `find` refuses the entire expression and runs no child when
	// an `-exec`/`-execdir`/`-ok`/`-okdir` has no `;` or `+` terminator and no
	// dynamic expansion that could supply one at runtime (GAP-0189).
	for _, act := range spec.Actions {
		switch act.Kind {
		case "-exec", "-execdir", "-ok", "-okdir":
			if act.Terminator == "" {
				dynamicTerm := false
				for _, ca := range args[act.OperandStart:act.OperandEnd] {
					if strings.ContainsAny(ca, "$`") {
						dynamicTerm = true
						break
					}
				}
				if !dynamicTerm {
					return FindDispatchResult{Class: FindSafeReadOnly, Scope: SurfaceNone}
				}
			}
		}
	}

	for _, act := range spec.Actions {
		switch act.Kind {
		case "-delete":
			res.Class = FindUncertainComplex
			res.Reason = UncertainComplexFind
		case "-fls", "-fprint", "-fprint0", "-fprintf":
			res.Class = FindUncertainComplex
			res.Reason = UncertainComplexFind
			if act.OperandStart < act.OperandEnd && act.OperandStart < len(args) {
				if sc, ok := ProtectedSurfaceReach(args[act.OperandStart], cwd, home); ok {
					res.ProtectedReach = true
					res.Scope = sc
				}
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			childArgv := args[act.OperandStart:act.OperandEnd]
			// Unwrap any static wrapper inside -exec / -execdir.
			unwrapped := UnwrapCanonicalWrapperArgv(childArgv)
			if unwrapped.Uncertain || (unwrapped.ChangedDir && !isNoopChdirTarget(unwrapped.DirTarget)) || unwrapped.SplitString || hasExecutionSensitiveEnv(unwrapped.EnvAssignments) {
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
			inlineSafeShell := false
			if !dynamicChild &&
				!res.FollowsLinks && !res.HasBooleanOr && !res.HasDebugFlag &&
				act.Kind != "-execdir" && act.Kind != "-okdir" &&
				!findRootsHaveProtectedSurface(roots, cwd, home) {
				if isReadOnlyInlineShellScript(unwrapped.InnerArgv, cwd, home) {
					inlineSafeShell = true
				} else if !argvContainsBracePlaceholder(childArgv) &&
					isStaticNoArgInlineShellSafe(unwrapped.InnerArgv, cwd, home, depth) {
					inlineSafeShell = true
				} else if len(roots) > 0 && !anyBroadOrProtectedFindRoot(roots, cwd, home) &&
					isSafeScopedColonTruncateShellScript(unwrapped.InnerArgv, cwd, home) {
					inlineSafeShell = true
				}
			}
			if !inlineSafeShell && (dynamicChild || isShellOrInterpreter(childProg) || !safeReadOnlyFindChildren[childProg] ||
				(childProg == "printf" && slices.Contains(unwrapped.InnerArgv[1:], "-v")) ||
				(childProg == "sort" && hasSortOutputFlag(unwrapped.InnerArgv[1:]))) {
				res.Class = FindUncertainComplex
				res.Reason = UncertainComplexFind
				// Shells/interpreters/dynamic children or execdir with debug/OR/symlink can reach anything.
				if dynamicChild || isShellOrInterpreter(childProg) || res.FollowsLinks || res.HasBooleanOr || res.HasDebugFlag || act.Kind == "-execdir" || act.Kind == "-okdir" {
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
// runnerGrammar describes a command dispatcher whose child command starts
// after its own known options and positional operands.
type runnerGrammar struct {
	operands int
	short    string
	flag     string
	long     map[string]bool
}

// knownRunnerGrammars is the single source of truth for dispatcher child
// offset calculation shared between actionfacts and hookpaths.
var knownRunnerGrammars = map[string]runnerGrammar{
	"xargs": {short: "adEILnPsJR", flag: "0eiloprtx", long: map[string]bool{
		"arg-file": true, "delimiter": true, "eof": true, "replace": true, "max-lines": true,
		"max-args": true, "max-procs": true, "max-chars": true, "null": false, "no-run-if-empty": false,
		"verbose": false, "interactive": false, "open-tty": false, "exit": false, "show-limits": false,
	}},
	"flock": {operands: 1, short: "wE", flag: "sxenouF", long: map[string]bool{
		"timeout": true, "conflict-exit-code": true, "shared": false, "exclusive": false,
		"nonblock": false, "nb": false, "close": false, "no-fork": false, "unlock": false,
	}},
	"chroot": {operands: 1, long: map[string]bool{"userspec": true, "groups": true, "skip-chdir": false}},
	"git": {short: "Cc", flag: "p", long: map[string]bool{
		"git-dir": true, "work-tree": true, "namespace": true, "exec-path": false, "no-pager": false,
		"paginate": false, "bare": false, "no-replace-objects": false,
	}},
	"busybox":  {},
	"toybox":   {},
	"fakeroot": {},
	"chronic":  {},
	"time":     {flag: "p"},
}

// IsKnownRunner reports whether prog has an authoritative option grammar in
// RunnerChildOffset.
func IsKnownRunner(prog string) bool {
	_, ok := knownRunnerGrammars[canonicalBaseName(prog)]
	return ok
}

// RunnerChildOffset returns the index within args (words after prog) where the
// dispatched child command begins, or (0, false) when prog is unknown, an
// option is dynamic (when static != nil), or an unrecognized option appears.
func RunnerChildOffset(prog string, args []string, static []bool) (int, bool) {
	spec, ok := knownRunnerGrammars[canonicalBaseName(prog)]
	if !ok {
		return 0, false
	}
	index := 0
	for ; index < len(args); index++ {
		if static != nil && (index >= len(static) || !static[index]) {
			return 0, false
		}
		word := args[index]
		if word == "--" {
			index++
			break
		}
		if !strings.HasPrefix(word, "-") || word == "-" {
			break
		}
		if strings.HasPrefix(word, "--") {
			name, _, attached := strings.Cut(word[2:], "=")
			takes, known := spec.long[name]
			if !known {
				return 0, false
			}
			if takes && !attached {
				index++
			}
			continue
		}
		for at := 1; at < len(word); at++ {
			if strings.IndexByte(spec.short, word[at]) >= 0 {
				if at+1 == len(word) {
					index++
				}
				break
			}
			if strings.IndexByte(spec.flag, word[at]) < 0 {
				return 0, false
			}
		}
	}
	index += spec.operands
	if index > len(args) {
		return len(args), true
	}
	return index, true
}

func AnalyzeXargsDispatch(argv []string, cwd, home string) FindDispatchResult {
	return analyzeXargsDispatchDepth(argv, cwd, home, 0, nil)
}

func analyzeXargsDispatchDepth(argv []string, cwd, home string, depth int, add func(UncertainEffect)) FindDispatchResult {
	res := FindDispatchResult{Class: FindSafeReadOnly, Scope: SurfaceNone}
	if len(argv) <= 1 {
		// Bare `xargs` runs `echo`.
		return res
	}
	args := argv[1:]
	opensTTY := false
	idx, ok := RunnerChildOffset("xargs", args, nil)
	if !ok {
		// Unknown xargs flag: fall back to conservative scan for child command.
		idx = 0
		for idx < len(args) && strings.HasPrefix(args[idx], "-") {
			tok := args[idx]
			if tok == "--" {
				idx++
				break
			}
			if tok == "-o" || tok == "--open-tty" {
				opensTTY = true
			}
			if tok == "-I" || tok == "-J" || tok == "-L" || tok == "-n" || tok == "-P" ||
				tok == "-s" || tok == "-d" || tok == "-E" || tok == "-a" || tok == "-R" {
				idx += 2
				continue
			}
			idx++
		}
	} else {
		for i := 0; i < idx && i < len(args); i++ {
			if args[i] == "-o" || args[i] == "--open-tty" {
				opensTTY = true
				break
			}
		}
	}
	if idx >= len(args) {
		return res
	}
	unwrapped := UnwrapCanonicalWrapperArgv(args[idx:])
	if unwrapped.Uncertain || (unwrapped.ChangedDir && !isNoopChdirTarget(unwrapped.DirTarget)) || unwrapped.SplitString || hasExecutionSensitiveEnv(unwrapped.EnvAssignments) {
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
	if !dynamicChild {
		if isReadOnlyInlineShellScript(unwrapped.InnerArgv, cwd, home) {
			return res
		}
		if isSafeInlineLogAppendScript(unwrapped.InnerArgv, cwd, home) {
			return res
		}
		if !opensTTY && isStaticNoArgInlineShell(unwrapped.InnerArgv, cwd, home) {
			if depth >= maxUncertainInlineRecursion {
				res.Class = FindUncertainComplex
				res.Reason = UncertainComplexFind
				res.ProtectedReach = true
				res.Scope = SurfaceAny
				return res
			}
			innerEffects := evaluateUncertainEffectsDepth(Input{
				Tool:       "Bash",
				Command:    unwrapped.InnerArgv[2],
				CWD:        cwd,
				ActiveHome: home,
			}, Facts{}, depth+1)
			if add != nil {
				for _, u := range innerEffects {
					add(u)
				}
				return res
			}
			for _, u := range innerEffects {
				if u.ProtectedReach {
					res.Class = FindUncertainComplex
					res.Reason = UncertainComplexFind
					res.ProtectedReach = true
					res.Scope = u.Scope
					return res
				}
			}
			return res
		}
	}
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

func argvContainsBracePlaceholder(argv []string) bool {
	for _, a := range argv {
		if strings.Contains(a, "{}") {
			return true
		}
	}
	return false
}

func isStaticNoArgInlineShell(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	switch canonicalBaseName(innerArgv[0]) {
	case "sh", "bash", "dash", "ash", "zsh":
	default:
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := innerArgv[2]
	if script == "" || len(script) > 16384 || strings.Contains(script, "{}") {
		return false
	}
	for _, extra := range innerArgv[3:] {
		if _, prot := ProtectedSurfaceReach(extra, cwd, home); prot {
			return false
		}
	}
	parsed, ok := shellparse.Parse(script)
	if !ok || parsed == nil {
		return false
	}
	return !scriptUsesOuterPositionalParams(parsed)
}

func isStaticNoArgInlineShellSafe(innerArgv []string, cwd, home string, depth int) bool {
	if depth >= maxUncertainInlineRecursion || !isStaticNoArgInlineShell(innerArgv, cwd, home) {
		return false
	}
	innerEffects := evaluateUncertainEffectsDepth(Input{
		Tool:       "Bash",
		Command:    innerArgv[2],
		CWD:        cwd,
		ActiveHome: home,
	}, Facts{}, depth+1)
	for _, u := range innerEffects {
		if u.ProtectedReach {
			return false
		}
	}
	return true
}

func scriptUsesOuterPositionalParams(file *syntax.File) bool {
	uses := false
	nodes := 0
	const maxNodes = 4096
	syntax.Walk(file, func(node syntax.Node) bool {
		if uses || node == nil {
			return false
		}
		nodes++
		if nodes > maxNodes {
			uses = true
			return false
		}
		switch n := node.(type) {
		case *syntax.FuncDecl:
			return false
		case *syntax.ParamExp:
			if n.Param != nil && isPositionalParamName(n.Param.Value) {
				uses = true
				return false
			}
		case *syntax.ForClause:
			if loop, ok := n.Loop.(*syntax.WordIter); ok && len(loop.Items) == 0 {
				uses = true
				return false
			}
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				p := canonicalBaseName(wordStaticText(n.Args[0]))
				if p == "shift" {
					uses = true
					return false
				}
			}
		}
		return true
	})
	return uses
}

func isPositionalParamName(name string) bool {
	if name == "@" || name == "*" || name == "#" {
		return true
	}
	if name == "" || name == "0" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func isSafeInlineLogAppendScript(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	switch canonicalBaseName(innerArgv[0]) {
	case "sh", "bash", "dash", "ash", "zsh":
	default:
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := innerArgv[2]
	if script == "" || len(script) > 2048 || strings.Contains(script, "{}") {
		return false
	}
	if _, prot := ProtectedSurfaceReach(script, cwd, home); prot {
		return false
	}
	for _, extra := range innerArgv[3:] {
		if _, prot := ProtectedSurfaceReach(extra, cwd, home); prot {
			return false
		}
	}
	parsed, ok := shellparse.Parse(script)
	if !ok || parsed == nil {
		return false
	}
	safe := true
	hasCmd := false
	nodes := 0
	syntax.Walk(parsed, func(node syntax.Node) bool {
		if !safe || node == nil {
			return false
		}
		nodes++
		if nodes > 128 {
			safe = false
			return false
		}
		switch n := node.(type) {
		case *syntax.FuncDecl, *syntax.DeclClause, *syntax.CmdSubst, *syntax.ProcSubst:
			safe = false
			return false
		case *syntax.Redirect:
			if isSafeReadOnlyRedirect(n) {
				return true
			}
			if n.Op != syntax.RdrOut && n.Op != syntax.AppOut {
				safe = false
				return false
			}
			target, dyn := wordProject(n.Word)
			if dyn || target == "" || strings.ContainsAny(target, "$`*?[]") || strings.Contains(target, "..") {
				safe = false
				return false
			}
			if _, prot := ProtectedSurfaceReach(target, cwd, home); prot {
				safe = false
				return false
			}
		case *syntax.CallExpr:
			if len(n.Assigns) > 0 || len(n.Args) == 0 {
				safe = false
				return false
			}
			hasCmd = true
			first, dyn := wordProject(n.Args[0])
			if dyn {
				safe = false
				return false
			}
			p := canonicalBaseName(first)
			if p != "echo" && p != "printf" {
				safe = false
				return false
			}
			if p == "printf" {
				for _, w := range n.Args[1:] {
					if wordStaticText(w) == "-v" {
						safe = false
						return false
					}
				}
			}
		}
		return true
	})
	return safe && hasCmd
}

func isSafeScopedColonTruncateShellScript(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	switch canonicalBaseName(innerArgv[0]) {
	case "sh", "bash", "dash", "ash", "zsh":
	default:
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := innerArgv[2]
	if script == "" || len(script) > 512 || strings.Contains(script, "{}") {
		return false
	}
	if _, prot := ProtectedSurfaceReach(script, cwd, home); prot {
		return false
	}
	parsed, ok := shellparse.Parse(script)
	if !ok || parsed == nil {
		return false
	}
	safe := true
	hasColon := false
	loopVar := ""
	nodes := 0
	syntax.Walk(parsed, func(node syntax.Node) bool {
		if !safe || node == nil {
			return false
		}
		nodes++
		if nodes > 64 {
			safe = false
			return false
		}
		switch n := node.(type) {
		case *syntax.FuncDecl, *syntax.DeclClause, *syntax.CmdSubst, *syntax.ProcSubst:
			safe = false
			return false
		case *syntax.ForClause:
			if loop, ok := n.Loop.(*syntax.WordIter); ok && len(loop.Items) == 0 && loop.Name != nil {
				loopVar = loop.Name.Value
			} else {
				safe = false
				return false
			}
		case *syntax.Redirect:
			if n.Op != syntax.RdrOut && n.Op != syntax.AppOut {
				safe = false
				return false
			}
			target := strings.TrimSpace(wordStaticText(n.Word))
			if loopVar == "" || (target != "$"+loopVar && target != "${"+loopVar+"}") {
				safe = false
				return false
			}
		case *syntax.CallExpr:
			if len(n.Assigns) > 0 || len(n.Args) != 1 {
				safe = false
				return false
			}
			first, dyn := wordProject(n.Args[0])
			if dyn || first != ":" {
				safe = false
				return false
			}
			hasColon = true
		}
		return true
	})
	return safe && hasColon
}

// safeReadOnlyInlineShellProgs is the closed set of strictly read-only viewer
// and text-formatting utilities allowed inside a literal `sh -c '...'` invoked
// by `find -exec` or `xargs`. Mutators, network clients, interpreters, shells,
// and wrappers are strictly excluded.
var safeReadOnlyInlineShellProgs = map[string]bool{
	"wc": true, "stat": true, "file": true, "head": true, "tail": true,
	"sha256sum": true, "shasum": true, "md5sum": true, "cksum": true,
	"ls": true, "basename": true, "dirname": true, "echo": true, "printf": true,
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "cat": true,
	"du": true, "readlink": true, "realpath": true, "sort": true, "uniq": true,
	"cut": true, "tr": true, "sed": true, "xxd": true, "hexdump": true,
	"od": true, "strings": true, "zcat": true, "gzcat": true, "bzcat": true,
	"xzcat": true, "zgrep": true, "jq": true, "test": true, "[": true, "[[": true,
	"true": true, "false": true, "nl": true, "fold": true, "rev": true,
	"comm": true, "diff": true, "cmp": true, "read": true,
}

func findRootsHaveProtectedSurface(roots []string, cwd, home string) bool {
	for _, r := range roots {
		if _, ok := ProtectedSurfaceReach(r, cwd, home); ok {
			return true
		}
	}
	return false
}

// isReadOnlyInlineShellScript proves a literal `sh -c <script>` / `bash -c <script>`
// invocation inside `find -exec` or `xargs` strictly read-only:
//   - Parses cleanly as POSIX within 256 AST nodes and 2048 bytes
//   - Zero protected-surface references
//   - Zero write redirections (only `2>/dev/null` or `2>&1` allowed)
//   - Zero function declarations, dynamic command names, or sensitive env writes
//   - Every invoked command is in safeReadOnlyInlineShellProgs (with strict
//     flag checks on `sed`, `sort`, and `printf`).
func isReadOnlyInlineShellScript(innerArgv []string, cwd, home string) bool {
	if len(innerArgv) < 3 {
		return false
	}
	shProg := canonicalBaseName(innerArgv[0])
	switch shProg {
	case "sh", "bash", "dash", "ash", "zsh":
	default:
		return false
	}
	if innerArgv[1] != "-c" {
		return false
	}
	script := innerArgv[2]
	if script == "" || len(script) > 2048 {
		return false
	}
	// Never allow `{}` placeholder interpolation directly inside `-c` shell code:
	// an attacker-controlled filename such as `$(id)` or `; rm ...` becomes
	// shell code injection. Safe callers pass `{}` as a positional argument
	// (`sh -c 'wc -l "$1"' _ {}`) instead.
	if strings.Contains(script, "{}") {
		return false
	}
	if _, prot := ProtectedSurfaceReach(script, cwd, home); prot {
		return false
	}
	for _, extra := range innerArgv[3:] {
		if _, prot := ProtectedSurfaceReach(extra, cwd, home); prot {
			return false
		}
	}
	parsed, ok := shellparse.Parse(script)
	if !ok || parsed == nil {
		return false
	}
	const maxInlineNodes = 256
	nodes := 0
	safe := true
	hasCmd := false
	syntax.Walk(parsed, func(node syntax.Node) bool {
		if !safe || node == nil {
			return false
		}
		nodes++
		if nodes > maxInlineNodes {
			safe = false
			return false
		}
		switch n := node.(type) {
		case *syntax.FuncDecl:
			safe = false
			return false
		case *syntax.DeclClause:
			safe = false
			return false
		case *syntax.Redirect:
			if !isSafeReadOnlyRedirect(n) {
				safe = false
				return false
			}
		case *syntax.CallExpr:
			for _, a := range n.Assigns {
				if a == nil || a.Name == nil {
					continue
				}
				if a.Name.Value == "IFS" && isInlineReadBuiltinCall(n.Args) {
					continue
				}
				role := ClassifyEnvVarRole(a.Name.Value)
				if role.IsExecutionSensitive() || role == EnvRolePath || role == EnvRoleHomeCWD {
					safe = false
					return false
				}
			}
			if len(n.Args) == 0 {
				return true
			}
			hasCmd = true
			first, dyn := wordProject(n.Args[0])
			if dyn {
				safe = false
				return false
			}
			p := canonicalBaseName(first)
			if !safeReadOnlyInlineShellProgs[p] {
				safe = false
				return false
			}
			callArgv := make([]string, 0, len(n.Args)-1)
			for _, w := range n.Args[1:] {
				txt, _ := wordProject(w)
				if _, prot := ProtectedSurfaceReach(txt, cwd, home); prot {
					safe = false
					return false
				}
				callArgv = append(callArgv, txt)
			}
			switch p {
			case "printf":
				if slices.Contains(callArgv, "-v") {
					safe = false
					return false
				}
			case "sort":
				if hasSortOutputFlag(callArgv) {
					safe = false
					return false
				}
			case "sed":
				if !isReadOnlySedArgs(callArgv) {
					safe = false
					return false
				}
			case "read":
				for _, tok := range callArgv {
					if strings.HasPrefix(tok, "-") {
						continue
					}
					role := ClassifyEnvVarRole(tok)
					if role.IsExecutionSensitive() || role == EnvRolePath || role == EnvRoleHomeCWD {
						safe = false
						return false
					}
				}
			}
		}
		return true
	})
	return safe && hasCmd
}

func isSafeReadOnlyRedirect(r *syntax.Redirect) bool {
	if r == nil {
		return false
	}
	switch r.Op {
	case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		return true
	case syntax.DplOut:
		// Allow `2>&1` only.
		fd := ""
		if r.N != nil {
			fd = r.N.Value
		}
		target := wordStaticText(r.Word)
		return fd == "2" && target == "1"
	case syntax.RdrOut:
		// Allow `>/dev/null` or `2>/dev/null` only.
		target := strings.TrimSpace(wordStaticText(r.Word))
		return target == "/dev/null"
	default:
		// Reject `>>`, `>|`, `<>`, `&>`, `&>>`, etc.
		return false
	}
}

func isReadOnlySedArgs(args []string) bool {
	expectExpr := false
	seenExpr := false
	for _, tok := range args {
		if expectExpr {
			if !isReadOnlySedExpr(tok) {
				return false
			}
			expectExpr = false
			seenExpr = true
			continue
		}
		if tok == "--" {
			break
		}
		if tok == "-e" || tok == "--expression" {
			expectExpr = true
			continue
		}
		if expr, ok := strings.CutPrefix(tok, "--expression="); ok {
			if !isReadOnlySedExpr(expr) {
				return false
			}
			seenExpr = true
			continue
		}
		if tok == "-i" || strings.HasPrefix(tok, "-i") || tok == "--in-place" || strings.HasPrefix(tok, "--in-place=") ||
			tok == "-f" || strings.HasPrefix(tok, "-f") || tok == "--file" || strings.HasPrefix(tok, "--file=") {
			return false
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
			if strings.ContainsAny(tok[1:], "if") {
				return false
			}
			continue
		}
		if strings.HasPrefix(tok, "--") {
			continue
		}
		if !seenExpr {
			if !isReadOnlySedExpr(tok) {
				return false
			}
			seenExpr = true
		}
	}
	return !expectExpr
}

// isReadOnlySedExpr allows strictly read-only sed scripts (simple `s<d>...<d>...<d>[gp0-9iI]*`
// substitutions and line-address print/delete filters), rejecting GNU `e` (exec),
// `w`/`W` (file write), and `r`/`R` (file read) commands.
func isReadOnlySedExpr(expr string) bool {
	s := strings.TrimSpace(expr)
	if s == "" {
		return false
	}
	// Split simple `;`-separated sed commands only when not inside a substitution.
	if strings.HasPrefix(s, "s") && len(s) >= 4 {
		delim := s[1]
		if delim == '\\' || delim == '\n' {
			return false
		}
		// Find 2nd and 3rd unescaped occurrences of delim.
		count := 0
		lastDelim := -1
		for i := 2; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == delim {
				count++
				if count == 2 {
					lastDelim = i
					break
				}
			}
		}
		if count != 2 || lastDelim < 0 {
			return false
		}
		flags := strings.TrimSpace(s[lastDelim+1:])
		for i := 0; i < len(flags); i++ {
			c := flags[i]
			if c == 'g' || c == 'p' || c == 'i' || c == 'I' || (c >= '0' && c <= '9') {
				continue
			}
			return false
		}
		return true
	}
	// Allow simple line-range print/delete (e.g. `1,20p`, `10q`, `1d`).
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == ',' || c == '$' || c == 'p' || c == 'd' || c == 'q' || c == ' ' {
			continue
		}
		return false
	}
	return true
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

func anyBroadOrProtectedFindRoot(roots []string, cwd, home string) bool {
	for _, r := range roots {
		if _, prot := ProtectedSurfaceReach(r, cwd, home); prot {
			return true
		}
		if isBroadOrProtectedFindRoot(r, cwd, home) {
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
	if r == "/" || r == "~" || r == "~/" || r == "$HOME" || r == "$HOME/" || r == "${HOME}" || r == "${HOME}/" || strings.Contains(r, "..") {
		return true
	}
	for _, hp := range []string{"~/", "$HOME/", "${HOME}/"} {
		if rest, ok := strings.CutPrefix(r, hp); ok {
			if rest == "" || strings.ContainsAny(rest, "$`*?[]") {
				return true
			}
			_, prot := ProtectedSurfaceReach(r, cwd, home)
			return prot
		}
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
			containsDefenseClawHookFileRef(s) {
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

func containsDefenseClawHookFileRef(s string) bool {
	const needle = "defenseclaw-hook"
	idx := 0
	for {
		pos := strings.Index(s[idx:], needle)
		if pos < 0 {
			return false
		}
		abs := idx + pos
		rest := s[abs+len(needle):]
		if !strings.HasPrefix(rest, "-enumerator") {
			return true
		}
		idx = abs + len(needle)
	}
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
	"command_not_found_handle": true, "command_not_found_handler": true, "zsh_directory_name": true,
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
// Analyze(), bounded to maxCommandBytes and maxUncertainASTNodes (16384).
func EvaluateUncertainEffects(input Input, facts Facts) []UncertainEffect {
	return evaluateUncertainEffectsDepth(input, facts, 0)
}

func evaluateUncertainEffectsDepth(input Input, facts Facts, depth int) []UncertainEffect {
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
		evaluateUncertainArgv(input.Argv, 1, input.CWD, input.ActiveHome, nil, add)
		return out
	}

	// Non-POSIX PowerShell/CMD commands: skip POSIX AST walk if dialect is explicitly PowerShell/CMD,
	// avoiding false positives on benign PowerShell syntax (`Format-List *`, `2>$null`).
	if facts.Parse.Dialect == DialectPowerShell || facts.Parse.Dialect == DialectCMD {
		if facts.Parse.Status == StatusLimitExceeded || facts.Parse.Status == StatusInvalid || facts.Parse.Status == StatusAmbiguous {
			if sc, ok := ProtectedSurfaceReach(command, input.CWD, input.ActiveHome); ok {
				add(UncertainEffect{
					Reason:         UncertainParseOrBudget,
					Scope:          sc,
					ProtectedReach: true,
				})
			}
		}
		return out
	}

	// 2. Parse POSIX shell AST. Genuine syntax errors touching a protected surface
	//    always emit UncertainParseOrBudget (closes GAP-4291 structurally).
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

	// 3. Budget caps on commands touching protected surfaces (closes GAP-2553).
	//    When actionfacts hit StatusLimitExceeded solely because of a long DATA
	//    operand (SplitOverLimitWords proves Code == 0 && QueryUnreadDanger == 0,
	//    e.g., a long markdown/review heredoc passed to `dcx`/`ssh`), do NOT
	//    spuriously fire UncertainParseOrBudget when the POSIX AST parsed cleanly.
	if facts.Parse.Status == StatusLimitExceeded {
		pureDataOverLimit := false
		if split, splitOK := SplitOverLimitWords(command); splitOK && split.Code == 0 && split.QueryUnreadDanger == 0 {
			pureDataOverLimit = true
		}
		if !pureDataOverLimit {
			if sc, reach := ProtectedSurfaceReach(command, input.CWD, input.ActiveHome); reach {
				add(UncertainEffect{
					Reason:         UncertainParseOrBudget,
					Scope:          sc,
					ProtectedReach: true,
				})
			}
		}
	} else if facts.Parse.Status == StatusAmbiguous {
		if sc, reach := ProtectedSurfaceReach(command, input.CWD, input.ActiveHome); reach {
			add(UncertainEffect{
				Reason:         UncertainParseOrBudget,
				Scope:          sc,
				ProtectedReach: true,
			})
		}
	}

	const maxUncertainASTNodes = 16384
	ctx := buildUncertainCommandContext(file, command, input.CWD, input.ActiveHome, maxUncertainASTNodes, depth)

	nodes := 0
	var cmdID int64
	budgetHit := false
	const maxNestedShellDepth = 2

	var walkFile func(f *syntax.File, depth int, curCtx *uncertainCommandContext)
	walkFile = func(f *syntax.File, depth int, curCtx *uncertainCommandContext) {
		stmtOf := map[*syntax.CallExpr]*syntax.Stmt{}
		syntax.Walk(f, func(node syntax.Node) bool {
			if node == nil || budgetHit {
				return false
			}
			nodes++
			if nodes > maxUncertainASTNodes {
				budgetHit = true
				return false
			}

			walkNestedBody := func(nestedBody string) {
				if depth >= maxNestedShellDepth || strings.TrimSpace(nestedBody) == "" || len(nestedBody) > maxCommandBytes {
					return
				}
				if nf, parsed := shellparse.Parse(nestedBody); parsed && nf != nil {
					nestedCtx := buildUncertainCommandContext(nf, nestedBody, input.CWD, input.ActiveHome, maxUncertainASTNodes-nodes, depth+1)
					if curCtx != nil && curCtx.hasProtectedReach {
						nestedCtx.hasProtectedReach = true
					}
					walkFile(nf, depth+1, nestedCtx)
				}
			}

			switch n := node.(type) {
			case *syntax.Stmt:
				if call, ok := n.Cmd.(*syntax.CallExpr); ok {
					stmtOf[call] = n
				}

			case *syntax.BinaryCmd:
				if depth < maxNestedShellDepth && n.Op == syntax.Pipe && n.X != nil && n.Y != nil {
					if yCall, ok := n.Y.Cmd.(*syntax.CallExpr); ok && len(yCall.Args) > 0 {
						base := unmodeledInnerShellName(yCall)
						isSourceStdin := (base == "source" || base == ".") && len(yCall.Args) >= 2 &&
							(wordStaticText(yCall.Args[1]) == "/dev/stdin" || wordStaticText(yCall.Args[1]) == "/dev/fd/0")
						if isShellProgram(base) || isSourceStdin {
							if body, ok := unmodeledPrintedScript(n.X); ok {
								walkNestedBody(body)
							}
						}
					}
				}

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
				evaluateDeclClauseUncertainty(n, cmdID, curCtx, add)

			case *syntax.CallExpr:
				cmdID++
				evaluateCallExprUncertainty(n, cmdID, input.CWD, input.ActiveHome, curCtx, add)
				if depth < maxNestedShellDepth {
					if nestedBody, ok := extractStaticNestedShellBody(n, stmtOf[n]); ok {
						walkNestedBody(nestedBody)
					} else if len(n.Args) >= 2 {
						base := unmodeledInnerShellName(n)
						if base == "source" || base == "." {
							if body, ok := unmodeledProcSubstScript(n.Args[1]); ok {
								walkNestedBody(body)
							}
						}
					}
				}
			}
			return true
		})
	}
	walkFile(file, 0, ctx)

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

func buildUncertainCommandContext(file *syntax.File, command, cwd, home string, maxNodes, depth int) *uncertainCommandContext {
	_ = command
	ctx := &uncertainCommandContext{
		cwd:             cwd,
		effectiveCWD:    cwd,
		home:            home,
		localVars:       map[string]string{},
		localVarDynamic: map[string]bool{},
		recursionDepth:  depth,
	}
	nodes := 0
	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			return false
		}
		nodes++
		if nodes > maxNodes {
			return false
		}
		if redir, ok := node.(*syntax.Redirect); ok {
			if redir.Word != nil && redir.Op != syntax.Hdoc && redir.Op != syntax.DashHdoc && redir.Op != syntax.WordHdoc {
				target := wordStaticText(redir.Word)
				if _, prot := ProtectedSurfaceReach(target, cwd, home); prot {
					ctx.hasProtectedReach = true
				}
			}
			return true
		}
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		if len(call.Args) == 0 {
			for _, a := range call.Assigns {
				if a == nil || a.Name == nil || a.Value == nil {
					continue
				}
				name := a.Name.Value
				if name == "" || name == "PATH" || name == "HOME" {
					continue
				}
				if resolved, ok := resolveStaticAssignmentValue(a.Value, ctx); ok && !ctx.localVarDynamic[name] {
					ctx.localVars[name] = resolved
				} else {
					ctx.localVarDynamic[name] = true
					delete(ctx.localVars, name)
				}
			}
			return true
		}
		argv := make([]string, 0, len(call.Args))
		firstDynamic := false
		for idx, w := range call.Args {
			txt, dyn := wordProject(w)
			if idx == 0 && dyn {
				firstDynamic = true
			}
			argv = append(argv, txt)
		}
		if len(argv) == 0 {
			return true
		}
		if firstDynamic {
			if expanded, ok := resolveSafeStaticCommandTemplate(call.Args[0], argv, ctx); ok {
				argv = expanded
				firstDynamic = false
			} else if resolved, ok := resolveSafeStaticHelperCommand(call.Args[0], argv[0], ctx); ok {
				argv[0] = resolved
				firstDynamic = false
			}
		}
		if !ctx.hasProtectedReach && callArgsHaveLocalProtectedReach(argv, firstDynamic, cwd, home) {
			ctx.hasProtectedReach = true
		}
		if firstDynamic {
			return true
		}
		unwrapped := UnwrapCanonicalWrapperArgv(argv)
		for _, w := range unwrapped.Wrappers {
			if w == "sudo" || w == "doas" {
				ctx.hasPrivilegeOrExecContext = true
			}
		}
		if len(unwrapped.InnerArgv) == 0 {
			return true
		}
		prog := canonicalBaseName(unwrapped.InnerArgv[0])
		switch prog {
		case "cd":
			if len(unwrapped.InnerArgv) >= 2 {
				target := unwrapped.InnerArgv[len(unwrapped.InnerArgv)-1]
				if !strings.HasPrefix(target, "-") {
					if resolved, ok := resolveStaticLeadingVar(target, ctx); ok {
						target = resolved
					}
					if strings.HasPrefix(target, "/") && !strings.ContainsAny(target, "$`*?[]") && !strings.Contains(target, "..") {
						ctx.effectiveCWD = path.Clean(target)
					} else if strings.HasPrefix(target, "~/") || strings.HasPrefix(target, "$HOME/") || strings.HasPrefix(target, "${HOME}/") {
						if !strings.ContainsAny(target[1:], "$`*?[]") && !strings.Contains(target, "..") {
							ctx.effectiveCWD = target
						}
					}
				}
			}
		case "sudo", "doas", "su", "runuser", "eval":
			ctx.hasPrivilegeOrExecContext = true
		case "chmod", "install":
			ctx.hasLocalChmod = true
			seenMode := false
			for _, tok := range unwrapped.InnerArgv[1:] {
				if strings.HasPrefix(tok, "-") {
					continue
				}
				if prog == "chmod" && !seenMode {
					seenMode = true
					continue
				}
				if strings.ContainsAny(tok, "`") {
					ctx.hasDynamicChmod = true
					continue
				}
				if resolved, ok := resolveStaticLeadingVar(tok, ctx); ok {
					ctx.chmodTargets = append(ctx.chmodTargets, resolved)
				} else if strings.HasPrefix(tok, "$HOME/") || strings.HasPrefix(tok, "${HOME}/") || strings.HasPrefix(tok, "~/") || !strings.Contains(tok, "$") {
					ctx.chmodTargets = append(ctx.chmodTargets, tok)
				} else {
					ctx.hasDynamicChmod = true
				}
			}
		case "find":
			for _, tok := range unwrapped.InnerArgv[1:] {
				if tok == "-exec" || tok == "-execdir" || tok == "-ok" || tok == "-okdir" {
					ctx.hasPrivilegeOrExecContext = true
					break
				}
			}
		case "xargs":
			if analyzeXargsDispatchDepth(unwrapped.InnerArgv, cwd, home, depth, nil).Class == FindUncertainComplex {
				ctx.hasPrivilegeOrExecContext = true
			}
		}
		return true
	})
	return ctx
}

func resolveStaticAssignmentValue(w *syntax.Word, ctx *uncertainCommandContext) (string, bool) {
	if w == nil || wordHasCmdSubst(w) {
		return "", false
	}
	var b strings.Builder
	appendParam := func(p *syntax.ParamExp) bool {
		if p == nil || p.Param == nil || p.Excl || p.Length || p.Width || p.Slice != nil || p.Repl != nil || p.Exp != nil {
			return false
		}
		name := p.Param.Value
		if name == "HOME" {
			b.WriteString("$HOME")
			return true
		}
		if ctx != nil && !ctx.localVarDynamic[name] {
			if val, ok := ctx.localVars[name]; ok && val != "" {
				b.WriteString(val)
				return true
			}
		}
		return false
	}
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
					if !appendParam(d) {
						return "", false
					}
				default:
					return "", false
				}
			}
		case *syntax.ParamExp:
			if !appendParam(p) {
				return "", false
			}
		default:
			return "", false
		}
	}
	val := b.String()
	if val == "" {
		return "", false
	}
	return val, true
}

func callArgsHaveLocalProtectedReach(argv []string, firstDynamic bool, cwd, home string) bool {
	if len(argv) == 0 {
		return false
	}
	prog := canonicalBaseName(argv[0])
	if !firstDynamic {
		unwrapped := UnwrapCanonicalWrapperArgv(argv)
		if len(unwrapped.InnerArgv) > 0 {
			prog = canonicalBaseName(unwrapped.InnerArgv[0])
			argv = unwrapped.InnerArgv
		}
	}
	switch prog {
	case "ssh", "dcx", "tui", "rd":
		for i := 1; i < len(argv); i++ {
			if argv[i] == "-F" || argv[i] == "-i" {
				if i+1 < len(argv) {
					if _, prot := ProtectedSurfaceReach(argv[i+1], cwd, home); prot {
						return true
					}
					i++
				}
			}
		}
		return false
	case "tmux":
		for _, tok := range argv[1:] {
			if tok == "send-keys" || tok == "send" {
				return false
			}
		}
	case "sed", "grep", "egrep", "fgrep", "rg":
		expectOptVal := false
		seenPattern := false
		for i := 1; i < len(argv); i++ {
			tok := argv[i]
			if expectOptVal {
				expectOptVal = false
				continue
			}
			if tok == "--" {
				for _, f := range argv[i+1:] {
					if _, prot := ProtectedSurfaceReach(f, cwd, home); prot {
						return true
					}
				}
				return false
			}
			if tok == "-e" || tok == "-f" || tok == "-m" || tok == "-A" || tok == "-B" || tok == "-C" || tok == "--regexp" {
				expectOptVal = true
				if tok == "-e" || tok == "--regexp" {
					seenPattern = true
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			if !seenPattern {
				seenPattern = true
				continue
			}
			if _, prot := ProtectedSurfaceReach(tok, cwd, home); prot {
				return true
			}
		}
		return false
	}
	for _, a := range argv[1:] {
		if _, prot := ProtectedSurfaceReach(a, cwd, home); prot {
			return true
		}
	}
	return false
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

func evaluateDeclClauseUncertainty(decl *syntax.DeclClause, cmdID int64, ctx *uncertainCommandContext, add func(UncertainEffect)) {
	variant := ""
	if decl.Variant != nil {
		variant = decl.Variant.Value
	}
	isNameref := false
	isExportFunc := false
	for _, a := range decl.Args {
		if a == nil {
			continue
		}
		// Detect nameref flags (`declare -n`, `local -n`, `typeset -n`) and `export -f`.
		// Note: `export -n` removes the export attribute; it is NOT a nameref.
		if a.Name == nil && a.Value != nil {
			lit := wordStaticText(a.Value)
			if strings.HasPrefix(lit, "-") && !strings.HasPrefix(lit, "--") {
				if variant != "export" && strings.ContainsRune(lit[1:], 'n') {
					isNameref = true
				}
				if variant == "export" && strings.ContainsRune(lit[1:], 'f') {
					isExportFunc = true
				}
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
		if isExportFunc {
			reach := (ctx != nil && ctx.hasProtectedReach) || shadowableCoreutils[canonicalBaseName(name)]
			add(UncertainEffect{
				Reason:         UncertainStartupEnv,
				Scope:          scopeOrAny(SurfaceAny, reach),
				ProtectedReach: reach,
				CommandID:      cmdID,
				Program:        "export",
			})
			continue
		}
		if isNameref {
			// Nameref targeting a sensitive env var or dynamic target can silently rebind startup/PATH/HOME;
			// any nameref in a command with protected reach can alias a write target.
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
			} else if ctx != nil && ctx.hasProtectedReach && strings.Contains(target, "[") {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        variant,
				})
			}
			continue
		}
		checkEnvVarMutation(name, rawVal, false, cmdID, variant, ctx, add)
	}
}

func isInlineReadBuiltinCall(callArgs []*syntax.Word) bool {
	if len(callArgs) == 0 {
		return false
	}
	first := canonicalBaseName(wordStaticText(callArgs[0]))
	if first == "read" {
		return true
	}
	if first == "builtin" && len(callArgs) >= 2 && canonicalBaseName(wordStaticText(callArgs[1])) == "read" {
		return true
	}
	return false
}

func evaluateCallExprUncertainty(call *syntax.CallExpr, cmdID int64, cwd, home string, ctx *uncertainCommandContext, add func(UncertainEffect)) {
	// 1. Inspect prefix inline assignments (`BASH_ENV=/tmp/x bash -c true`, `PATH=/tmp:$PATH cmd`).
	for _, assign := range call.Assigns {
		if assign == nil || assign.Name == nil {
			continue
		}
		rawVal := ""
		if assign.Value != nil {
			rawVal = wordRawText(assign.Value)
		}
		// Inline `IFS=... read ...` scopes IFS strictly to the `read` builtin and
		// cannot hijack word splitting or command lookup of any other statement.
		if assign.Name.Value == "IFS" && isInlineReadBuiltinCall(call.Args) {
			continue
		}
		if isSafeInlineSystemLoaderAssign(assign.Name.Value, rawVal, call.Args) {
			continue
		}
		checkEnvVarMutation(assign.Name.Value, rawVal, false, cmdID, "", ctx, add)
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
		// If argv[0] is a clean statically-bound user helper script prefix
		// (e.g. `K=/home/alice/.../scripts/mac; $K/dcx ...`), resolve it safely
		// without treating it as untrusted dynamic dispatch, while NEVER
		// exempting command substitutions (`$(printf ln)`), `/tmp`, system bins,
		// shells, interpreters, wrappers, or shadowable coreutils.
		if resolved, ok := resolveSafeStaticHelperCommand(call.Args[0], argv[0], ctx); ok {
			argv[0] = resolved
			evaluateUncertainArgv(argv, cmdID, cwd, home, ctx, add)
			return
		}
		if expanded, ok := resolveSafeStaticCommandTemplate(call.Args[0], argv, ctx); ok {
			evaluateUncertainArgv(expanded, cmdID, cwd, home, ctx, add)
			return
		}
		// Dynamic command name (`$CMD ...` or `"$(echo env)" ...`).
		fullText := strings.Join(argv, " ")
		sc, reach := ProtectedSurfaceReach(fullText, cwd, home)
		if !reach && ctx != nil {
			if resolved, ok := resolveStaticLeadingVar(argv[0], ctx); ok {
				if sc2, r2 := ProtectedSurfaceReach(resolved, cwd, home); r2 {
					sc, reach = sc2, true
				}
			}
		}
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

	evaluateUncertainArgv(argv, cmdID, cwd, home, ctx, add)
}

// resolveSafeStaticHelperCommand resolves `argv[0]` such as `$K/dcx` or `$D`
// when the leading variable was statically assigned a clean non-writable
// non-system-bin absolute path in the same command AND the resolved executable
// basename is not a shell, interpreter, wrapper, or shadowable coreutil.
func isSafeStaticUserHelperPath(p, cwd, home string) (string, bool) {
	if p == "" || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n") {
		return "", false
	}
	// Clean ~/..., $HOME/..., ${HOME}/... subpaths (matching resolveSafeToolchainPathSegment).
	for _, homePfx := range []string{"~/", "$HOME/", "${HOME}/"} {
		if rest, ok := strings.CutPrefix(p, homePfx); ok {
			if rest == "" || strings.ContainsAny(rest, "$`(){}[]*?~") {
				return "", false
			}
			if _, prot := ProtectedSurfaceReach(p, cwd, home); prot {
				return "", false
			}
			base := canonicalBaseName(rest)
			if base == "" || isShellOrInterpreter(base) || isKnownWrapperName(base) || shadowableCoreutils[base] {
				return "", false
			}
			return p, true
		}
	}
	if strings.ContainsAny(p, "$`(){}[]*?~") {
		return "", false
	}
	if strings.HasPrefix(p, "/") {
		clean := path.Clean(p)
		if isWorldWritablePrefix(clean) || isStandardSystemPathDir(path.Dir(clean)) {
			return "", false
		}
		if _, prot := ProtectedSurfaceReach(clean, cwd, home); prot {
			return "", false
		}
		base := canonicalBaseName(clean)
		if base == "" || isShellOrInterpreter(base) || isKnownWrapperName(base) || shadowableCoreutils[base] {
			return "", false
		}
		return clean, true
	}
	// Clean non-dot relative helper path (e.g. `lane/scripts/h.sh`), rejecting
	// world-writable CWDs so `/tmp` scripts are never treated as safe helpers.
	if strings.Contains(p, "/") && !strings.HasPrefix(p, ".") {
		if cwd != "" && isWorldWritablePrefix(path.Clean(cwd)) {
			return "", false
		}
		if _, prot := ProtectedSurfaceReach(p, cwd, home); prot {
			return "", false
		}
		base := canonicalBaseName(p)
		if base == "" || isShellOrInterpreter(base) || isKnownWrapperName(base) || shadowableCoreutils[base] {
			return "", false
		}
		return p, true
	}
	return "", false
}

func resolveSafeStaticHelperCommand(w *syntax.Word, projected string, ctx *uncertainCommandContext) (string, bool) {
	if ctx == nil || w == nil || len(ctx.localVars) == 0 {
		return "", false
	}
	// Reject any command substitution, arithmetic expansion, or backtick inside argv[0].
	if wordHasCmdSubst(w) {
		return "", false
	}
	resolved, ok := resolveStaticLeadingVar(projected, ctx)
	if !ok {
		return "", false
	}
	return isSafeStaticUserHelperPath(resolved, ctx.effectiveCWD, ctx.home)
}

var safeStaticTemplatePrograms = map[string]bool{
	"ssh": true, "scp": true, "sftp": true, "rsync": true,
	"tmux": true, "git": true, "gh": true,
	"python3": true, "python": true,
	"docker": true, "kubectl": true, "helm": true,
	"tui": true, "dcx": true, "rd": true,
}

func resolveSafeStaticCommandTemplate(w *syntax.Word, argv []string, ctx *uncertainCommandContext) ([]string, bool) {
	if ctx == nil || w == nil || len(argv) == 0 || len(ctx.localVars) == 0 || wordHasCmdSubst(w) {
		return nil, false
	}
	raw := strings.TrimSpace(argv[0])
	var name string
	if strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") {
		name = raw[2 : len(raw)-1]
	} else if strings.HasPrefix(raw, "$") && len(raw) > 1 {
		name = raw[1:]
	} else {
		return nil, false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return nil, false
		}
	}
	if ctx.localVarDynamic[name] {
		return nil, false
	}
	val, ok := ctx.localVars[name]
	if !ok || val == "" {
		return nil, false
	}
	toks := strings.Fields(val)
	if len(toks) == 0 {
		return nil, false
	}
	head := toks[0]
	base := canonicalBaseName(head)
	if safeStaticTemplatePrograms[base] {
		if strings.ContainsAny(head, "$`(){}[]*?~") {
			return nil, false
		}
	} else {
		cleanHead, ok := isSafeStaticUserHelperPath(head, ctx.effectiveCWD, ctx.home)
		if !ok {
			return nil, false
		}
		toks[0] = cleanHead
	}
	expanded := make([]string, 0, len(toks)+len(argv)-1)
	expanded = append(expanded, toks...)
	expanded = append(expanded, argv[1:]...)
	return expanded, true
}

func wordHasCmdSubst(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			return true
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				switch dp.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
					return true
				}
			}
		}
	}
	return false
}

func evaluateUncertainArgv(argv []string, cmdID int64, cwd, home string, ctx *uncertainCommandContext, add func(UncertainEffect)) {
	if len(argv) == 0 {
		return
	}

	// Unwrap canonical prefix wrappers ONCE.
	unwrapped := UnwrapCanonicalWrapperArgv(argv)
	nonRootSudoUser := isSafeNonRootSudoEnvPathContext(argv, unwrapped)
	for _, ea := range unwrapped.EnvAssignments {
		if nonRootSudoUser && ea.Name == "PATH" && !ea.DynamicName && isSafeNonRootUserLocalPath(ea.RawValue, cwd, home) {
			continue
		}
		checkEnvVarMutation(ea.Name, ea.RawValue, ea.DynamicName, cmdID, "env", ctx, add)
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
	// A no-op `--chdir=.` leaves the working directory unchanged.
	if unwrapped.ChangedDir && !isNoopChdirTarget(unwrapped.DirTarget) && (prog == "git" || isShellOrInterpreter(prog)) {
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        prog,
		})
	}

	depth := 0
	if ctx != nil {
		depth = ctx.recursionDepth
	}

	switch prog {
	case "find":
		fr := analyzeFindDispatchDepth(inner, cwd, home, depth)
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
		xr := analyzeXargsDispatchDepth(inner, cwd, home, depth, add)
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
					checkEnvVarMutation(target, "", false, cmdID, "printf", nil, add)
				}
				break
			}
			if inner[i] == "--" {
				break
			}
		}

	case "read", "mapfile", "readarray":
		// `read ... BASH_ENV` / `mapfile ... PATH` binding sensitive startup/PATH vars (`GAP-3428`, `GAP-4109`).
		// `mapfile -C <callback>` / `readarray -tC <callback>` executes arbitrary function per quantum.
		for _, tok := range inner[1:] {
			if tok == "--" {
				break
			}
			if strings.HasPrefix(tok, "-") {
				if (prog == "mapfile" || prog == "readarray") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'C') {
					add(UncertainEffect{
						Reason:         UncertainDynamicDispatch,
						Scope:          SurfaceAny,
						ProtectedReach: true,
						CommandID:      cmdID,
						Program:        prog,
					})
				}
				continue
			}
			checkEnvVarMutation(tok, "", false, cmdID, prog, nil, add)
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
		// `shopt -s lastpipe` alters pipeline subshell variable scoping.
		enable := false
		for _, tok := range inner[1:] {
			if tok == "-s" {
				enable = true
				continue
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
			if enable && (tok == "lastpipe" || strings.ContainsAny(tok, "$`")) && ctx != nil && ctx.hasProtectedReach {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "shopt",
				})
				break
			}
		}

	case "setopt", "unsetopt", "emulate":
		// Zsh option / emulation mutation changes word splitting, array indexing, and aliases.
		reach := ctx != nil && ctx.hasProtectedReach
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          scopeOrAny(SurfaceAny, reach),
			ProtectedReach: reach,
			CommandID:      cmdID,
			Program:        prog,
		})

	case "trap":
		// Installing a non-reset trap handler executes deferred shell code on signals/DEBUG/EXIT.
		if ctx != nil && ctx.hasProtectedReach && isTrapInstallArgs(inner[1:]) {
			add(UncertainEffect{
				Reason:         UncertainDynamicDispatch,
				Scope:          SurfaceAny,
				ProtectedReach: true,
				CommandID:      cmdID,
				Program:        "trap",
			})
		}

	case "bash", "sh", "zsh", "ksh", "dash", "mksh", "ash":
		if ctx != nil && ctx.hasProtectedReach {
			for i := 1; i < len(inner); i++ {
				if inner[i] == "--" {
					break
				}
				if (inner[i] == "-O" || inner[i] == "+O") && i+1 < len(inner) && inner[i+1] == "lastpipe" {
					add(UncertainEffect{
						Reason:         UncertainDynamicDispatch,
						Scope:          SurfaceAny,
						ProtectedReach: true,
						CommandID:      cmdID,
						Program:        prog,
					})
					break
				}
			}
		}

	case "git":
		evaluateGitDispatchUncertainty(inner, cmdID, cwd, home, ctx, add)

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

	case "eval":
		fullText := strings.Join(inner[1:], " ")
		sc, reach := evaluateEvalBodyReach(fullText, inner[1:], cwd, home, depth, add)
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          scopeOrAny(sc, reach),
			ProtectedReach: reach,
			CommandID:      cmdID,
			Program:        prog,
		})

	case "source", ".":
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

func isNoopChdirTarget(dir string) bool {
	d := strings.TrimSpace(dir)
	return d == "." || d == "./"
}

func isSafeNonRootSudoEnvPathContext(argv []string, unwrapped CanonicalWrapperResult) bool {
	if len(unwrapped.InnerArgv) == 0 || !slices.Contains(unwrapped.Wrappers, "sudo") || !slices.Contains(unwrapped.Wrappers, "env") {
		return false
	}
	prog := canonicalBaseName(unwrapped.InnerArgv[0])
	if prog == "" || isShellOrInterpreter(prog) || isKnownWrapperName(prog) || shadowableCoreutils[prog] {
		return false
	}
	for i := 0; i < len(argv)-1; i++ {
		if canonicalBaseName(argv[i]) == "sudo" {
			for j := i + 1; j < len(argv); j++ {
				tok := argv[j]
				if tok == "--" || (!strings.HasPrefix(tok, "-") && !isEnvAssignToken(tok)) {
					break
				}
				if tok == "-u" && j+1 < len(argv) {
					u := strings.TrimSpace(argv[j+1])
					return u != "" && u != "root" && u != "0" && !strings.ContainsAny(u, "$`")
				}
				if rest, ok := strings.CutPrefix(tok, "-u"); ok && rest != "" {
					return rest != "root" && rest != "0" && !strings.ContainsAny(rest, "$`")
				}
			}
			break
		}
	}
	return false
}

func isSafeNonRootUserLocalPath(rawVal, cwd, home string) bool {
	v := strings.TrimSpace(strings.Trim(rawVal, `"'`))
	if v == "" {
		return false
	}
	parts := strings.Split(v, ":")
	seenSystem := false
	for _, seg := range parts {
		if seg == "" || strings.Contains(seg, "..") || strings.ContainsAny(seg, "$`(){}[]*?~") || !strings.HasPrefix(seg, "/") {
			return false
		}
		clean := path.Clean(seg)
		if isWorldWritablePrefix(clean) {
			return false
		}
		if _, prot := ProtectedSurfaceReach(clean, cwd, home); prot {
			return false
		}
		if isStandardSystemPathDir(clean) {
			seenSystem = true
			continue
		}
		if strings.HasSuffix(clean, "/.local/bin") && (strings.HasPrefix(clean, "/home/") || strings.HasPrefix(clean, "/Users/")) {
			continue
		}
		return false
	}
	return seenSystem
}

func evaluateEvalBodyReach(fullText string, args []string, cwd, home string, depth int, add func(UncertainEffect)) (SurfaceScope, bool) {
	parsed, ok := shellparse.Parse(fullText)
	if ok && parsed != nil && depth < maxUncertainInlineRecursion {
		innerEffects := evaluateUncertainEffectsDepth(Input{
			Tool:       "Bash",
			Command:    fullText,
			CWD:        cwd,
			ActiveHome: home,
		}, Facts{}, depth+1)
		for _, u := range innerEffects {
			if add != nil {
				add(u)
			}
		}
	}
	if hasStartupKeywordInArgs(args) {
		return SurfaceAny, true
	}
	if !ok || parsed == nil {
		return ProtectedSurfaceReach(fullText, cwd, home)
	}
	scope := SurfaceNone
	reach := false
	nodes := 0
	syntax.Walk(parsed, func(node syntax.Node) bool {
		if reach || node == nil {
			return false
		}
		nodes++
		if nodes > 4096 {
			sc, ok := ProtectedSurfaceReach(fullText, cwd, home)
			scope, reach = sc, ok
			return false
		}
		if redir, ok := node.(*syntax.Redirect); ok {
			if redir.Word != nil && redir.Op != syntax.Hdoc && redir.Op != syntax.DashHdoc && redir.Op != syntax.WordHdoc {
				if sc, prot := ProtectedSurfaceReach(wordStaticText(redir.Word), cwd, home); prot {
					scope, reach = sc, true
					return false
				}
			}
			return true
		}
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		argv := make([]string, 0, len(call.Args))
		firstDynamic := false
		for i, w := range call.Args {
			txt, dyn := wordProject(w)
			if i == 0 && dyn {
				firstDynamic = true
			}
			argv = append(argv, txt)
		}
		prog := canonicalBaseName(argv[0])
		if !firstDynamic {
			unwrapped := UnwrapCanonicalWrapperArgv(argv)
			if len(unwrapped.InnerArgv) > 0 {
				prog = canonicalBaseName(unwrapped.InnerArgv[0])
				argv = unwrapped.InnerArgv
			}
		}
		if !firstDynamic && prog == "ls" {
			return true
		}
		if callArgsHaveLocalProtectedReach(argv, firstDynamic, cwd, home) {
			for _, a := range argv[1:] {
				if sc, prot := ProtectedSurfaceReach(a, cwd, home); prot {
					scope, reach = sc, true
					return false
				}
			}
			scope, reach = SurfaceAny, true
			return false
		}
		return true
	})
	return scope, reach
}

func isSafeInlineSystemLoaderAssign(name, rawVal string, callArgs []*syntax.Word) bool {
	if len(callArgs) == 0 || ClassifyEnvVarRole(name) != EnvRoleLoader {
		return false
	}
	prog := canonicalBaseName(wordStaticText(callArgs[0]))
	if prog == "" || isShellOrInterpreter(prog) {
		return false
	}
	v := strings.Trim(strings.TrimSpace(rawVal), `"'`)
	if v == "" || strings.ContainsAny(v, "$`(){}[]*?~") || strings.Contains(v, "..") {
		return false
	}
	if strings.TrimSpace(name) == "LD_LIBRARY_PATH" && !isKnownWrapperName(prog) && !shadowableCoreutils[prog] {
		parts := strings.Split(v, ":")
		if len(parts) == 0 {
			return false
		}
		for _, seg := range parts {
			if seg == "" || !strings.HasPrefix(seg, "/") {
				return false
			}
			clean := path.Clean(seg)
			if isWorldWritablePrefix(clean) {
				return false
			}
			ok := false
			for _, pfx := range []string{"/usr/local/lib", "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/opt/"} {
				if clean == pfx || strings.HasPrefix(clean, pfx+"/") || (strings.HasSuffix(pfx, "/") && strings.HasPrefix(clean, pfx)) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	if strings.Contains(v, ":") {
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

func checkEnvVarMutation(name, rawVal string, dynamicName bool, cmdID int64, prog string, ctx *uncertainCommandContext, add func(UncertainEffect)) {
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
		// Benign local/repo PYTHONPATH pointing to non-writable directories
		// with no protected-surface reach or privilege escalation.
		if strings.TrimSpace(name) == "PYTHONPATH" && rawVal != "" && isSafePythonPathAssignment(rawVal, ctx) {
			return
		}
		add(UncertainEffect{
			Reason:         UncertainStartupEnv,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        prog,
		})
	case role == EnvRolePath:
		if rawVal == "" || !isSafeToolchainPathAssignment(rawVal, ctx) {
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

func evaluateGitDispatchUncertainty(argv []string, cmdID int64, cwd, home string, ctx *uncertainCommandContext, add func(UncertainEffect)) {
	args := argv[1:]
	// Parse ONLY global git options before the git subcommand so subcommand
	// flags (e.g. `git grep -c "func $t"`) are never confused with `git -c`.
	var dynamicCDirs []string
	var subcmd string
	var subArgs []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			if i+1 < len(args) {
				subcmd = args[i+1]
				subArgs = args[i+2:]
			}
			break
		}
		if !strings.HasPrefix(tok, "-") {
			subcmd = tok
			subArgs = args[i+1:]
			break
		}
		if tok == "-c" && i+1 < len(args) {
			rawKV := strings.TrimSpace(args[i+1])
			rawKey, rawVal, hasEq := strings.Cut(rawKV, "=")
			key := strings.ToLower(strings.TrimSpace(rawKey))
			if (isGitExecConfigKey(key) && !isSafeGitExecConfigOverride(key, rawVal, hasEq)) || strings.ContainsAny(key, "$`") {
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
			rawKV := strings.TrimSpace(tok[2:])
			rawKey, rawVal, hasEq := strings.Cut(rawKV, "=")
			key := strings.ToLower(strings.TrimSpace(rawKey))
			if (isGitExecConfigKey(key) && !isSafeGitExecConfigOverride(key, rawVal, hasEq)) || strings.ContainsAny(key, "$`") {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
			continue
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
		isDashC := false
		checkDir := false
		if tok == "-C" && i+1 < len(args) {
			dir = args[i+1]
			isDashC = true
			checkDir = true
			i++
		} else if strings.HasPrefix(tok, "-C") && len(tok) > 2 {
			dir = tok[2:]
			isDashC = true
			checkDir = true
		} else if tok == "--git-dir" && i+1 < len(args) {
			dir = args[i+1]
			checkDir = true
			i++
		} else if rest, ok := strings.CutPrefix(tok, "--git-dir="); ok {
			dir = rest
			checkDir = true
		} else if (tok == "--work-tree" || tok == "--namespace" || tok == "--super-prefix" || tok == "--list-cmds") && i+1 < len(args) {
			i++
			continue
		}
		if checkDir {
			// Resolve static local vars if available so e.g. `D=/tmp/evil; git -C $D status`
			// is still caught as world-writable `/tmp`.
			resolvedDir := dir
			if res, ok := resolveStaticLeadingVar(dir, ctx); ok {
				resolvedDir = res
			}
			if sc, ok := ProtectedSurfaceReach(resolvedDir, cwd, home); ok {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          sc,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
			if isWorldWritablePrefix(path.Clean(resolvedDir)) {
				add(UncertainEffect{
					Reason:         UncertainDynamicDispatch,
					Scope:          SurfaceAny,
					ProtectedReach: true,
					CommandID:      cmdID,
					Program:        "git",
				})
				return
			}
			if strings.ContainsAny(resolvedDir, "$`") {
				// Defer `-C <var>` or `--git-dir=$HOME/<clean-subpath>` until we inspect
				// the git subcommand: strictly read-only subcommands with no `-c` exec
				// keys are safe; arbitrary `--git-dir <var>` or command substitution stays flagged.
				if (isDashC && isSimpleVarRefPath(resolvedDir)) || isCleanHomeSubpath(resolvedDir) {
					dynamicCDirs = append(dynamicCDirs, resolvedDir)
				} else {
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
		}
	}

	if len(dynamicCDirs) > 0 && !isReadOnlyGitSubcommand(subcmd, subArgs) {
		add(UncertainEffect{
			Reason:         UncertainDynamicDispatch,
			Scope:          SurfaceAny,
			ProtectedReach: true,
			CommandID:      cmdID,
			Program:        "git",
		})
	}
}

func isSimpleVarRefPath(s string) bool {
	if s == "" || strings.Contains(s, "`") || s == "$" {
		return false
	}
	// Require at least one named variable (`$r`, `${repo}`, `$wt/sub`), not bare `$`
	// which wordProject emits for command substitution `$(...)`.
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		if i+1 >= len(s) {
			return false
		}
		next := s[i+1]
		if next == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end <= 0 {
				return false
			}
			i += end + 2
			continue
		}
		if (next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z') || next == '_' {
			continue
		}
		return false
	}
	return true
}

func isReadOnlyGitSubcommand(subcmd string, subArgs []string) bool {
	switch subcmd {
	case "rev-parse", "status", "cat-file", "show", "diff", "grep", "log",
		"merge-base", "ls-files", "ls-tree", "rev-list", "describe",
		"symbolic-ref", "for-each-ref", "show-ref", "name-rev", "shortlog", "blame":
		return true
	case "remote":
		if len(subArgs) == 0 {
			return true
		}
		switch subArgs[0] {
		case "-v", "--verbose", "get-url", "show":
			return true
		}
		return false
	case "branch":
		// Allow `git branch` ONLY when strictly read-only (`--show-current`,
		// `--list`, `-a`, `-r`, `-v`, `--contains`, or zero positional args)
		// and never with mutating flags.
		hasPositional := false
		for _, a := range subArgs {
			if a == "--" {
				break
			}
			if a == "-d" || a == "-D" || a == "-m" || a == "-M" || a == "-c" || a == "-C" ||
				a == "-f" || a == "-u" || a == "--delete" || a == "--move" || a == "--copy" ||
				a == "--force" || a == "--set-upstream-to" || strings.HasPrefix(a, "--set-upstream-to=") ||
				a == "--unset-upstream" || a == "--edit-description" {
				return false
			}
			if !strings.HasPrefix(a, "-") {
				hasPositional = true
			}
		}
		return !hasPositional || slices.Contains(subArgs, "--list") || slices.Contains(subArgs, "--contains")
	}
	return false
}

func isSafeGitExecConfigOverride(key, rawVal string, hasEq bool) bool {
	if key != "credential.helper" || !hasEq {
		return false
	}
	v := strings.TrimSpace(strings.Trim(rawVal, `"'`))
	return v == "" || v == "!gh auth git-credential"
}

func isCleanHomeSubpath(s string) bool {
	for _, hp := range []string{"$HOME/", "${HOME}/"} {
		if rest, ok := strings.CutPrefix(s, hp); ok {
			return rest != "" && !strings.Contains(rest, "..") && !strings.ContainsAny(rest, "$`(){}[]*?~")
		}
	}
	return false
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
				case *syntax.CmdSubst:
					if summary, ok := safeToolchainCmdSubst(d); ok {
						b.WriteString(summary)
					} else {
						b.WriteString("$")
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
		case *syntax.CmdSubst:
			if summary, ok := safeToolchainCmdSubst(p); ok {
				b.WriteString(summary)
			} else {
				b.WriteString("$")
			}
		default:
			b.WriteString("$")
		}
	}
	return b.String()
}

// safeToolchainCmdSubst recognizes the closed set of read-only toolchain root
// queries (`$(go env GOROOT)`, `$(go env GOPATH)`, `$(brew --prefix)`,
// `$(pyenv root)`, `$(npm prefix -g)`) for benign PATH assignments.
func safeToolchainCmdSubst(cs *syntax.CmdSubst) (string, bool) {
	if cs == nil || len(cs.Stmts) != 1 || cs.Stmts[0] == nil || len(cs.Stmts[0].Redirs) > 0 {
		return "", false
	}
	call, ok := cs.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) < 2 || len(call.Args) > 3 {
		return "", false
	}
	words := make([]string, len(call.Args))
	for i, w := range call.Args {
		s, dyn := wordProject(w)
		if dyn {
			return "", false
		}
		words[i] = s
	}
	joined := strings.Join(words, " ")
	switch joined {
	case "go env GOROOT", "go env GOPATH", "brew --prefix", "pyenv root", "npm prefix -g":
		return "$(" + joined + ")", true
	}
	return "", false
}

// isTrapInstallArgs reports whether args to `trap` install an active handler
// (excluding queries `-p`/`-l` and explicit resets `-` or empty action).
func isTrapInstallArgs(args []string) bool {
	i := 0
	for i < len(args) {
		if args[i] == "--" {
			i++
			break
		}
		if args[i] == "-l" || args[i] == "-p" {
			return false
		}
		if strings.HasPrefix(args[i], "-") && args[i] != "-" {
			i++
			continue
		}
		break
	}
	if len(args)-i < 2 {
		return false
	}
	action := strings.TrimSpace(args[i])
	return action != "" && action != "-"
}

// extractStaticNestedShellBody returns a static `-c` script or literal
// here-document fed to a shell (`sh`, `bash`, `zsh`, `ksh`, `dash`, `mksh`,
// `ash`), unwrapping leading wrappers via UnwrapCanonicalWrapperArgv. Shells
// invoked with `-n` / `--noexec` do not execute commands and return false.
func extractStaticNestedShellBody(call *syntax.CallExpr, stmt *syntax.Stmt) (string, bool) {
	if call == nil || len(call.Args) == 0 {
		return "", false
	}
	argv := make([]string, len(call.Args))
	dyn := make([]bool, len(call.Args))
	for i, w := range call.Args {
		argv[i], dyn[i] = wordProject(w)
	}
	if dyn[0] {
		return "", false
	}
	unwrapped := UnwrapCanonicalWrapperArgv(argv)
	if len(unwrapped.InnerArgv) == 0 || unwrapped.InnerOffset >= len(call.Args) {
		return "", false
	}
	off := unwrapped.InnerOffset
	if dyn[off] {
		return "", false
	}
	prog := canonicalBaseName(unwrapped.InnerArgv[0])
	switch prog {
	case "sh", "bash", "dash", "zsh", "ksh", "mksh", "ash":
	default:
		return "", false
	}
	args := unwrapped.InnerArgv[1:]
	argsDyn := dyn[off+1:]
	readsStdin := true
	forcedStdin := false
	for i := 0; i < len(args); i++ {
		if argsDyn[i] {
			if !forcedStdin {
				readsStdin = false
			}
			break
		}
		tok := args[i]
		if tok == "--" || tok == "-" {
			if i+1 < len(args) && !forcedStdin {
				next := args[i+1]
				if !argsDyn[i+1] && (next == "/dev/stdin" || next == "/dev/fd/0" || next == "-") {
					readsStdin = true
				} else {
					readsStdin = false
				}
			}
			break
		}
		if tok == "--noexec" {
			return "", false
		}
		if strings.HasPrefix(tok, "--") {
			if tok == "--rcfile" || tok == "--init-file" {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+") {
			flagPart := tok[1:]
			if strings.HasPrefix(tok, "-") && strings.ContainsRune(flagPart, 'n') && !strings.ContainsRune(flagPart, 'o') && !strings.ContainsRune(flagPart, 'O') {
				return "", false
			}
			if strings.HasPrefix(tok, "-") && strings.ContainsRune(flagPart, 's') && !strings.ContainsRune(flagPart, 'o') && !strings.ContainsRune(flagPart, 'O') {
				forcedStdin = true
			}
			if (strings.HasSuffix(flagPart, "o") || strings.HasSuffix(flagPart, "O")) && i+1 < len(args) {
				if !argsDyn[i+1] && args[i+1] == "noexec" {
					return "", false
				}
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") && strings.ContainsRune(flagPart, 'c') && !strings.ContainsRune(flagPart, 'o') && !strings.ContainsRune(flagPart, 'O') {
				if i+1 < len(args) && !argsDyn[i+1] {
					return args[i+1], true
				}
				return "", false
			}
			continue
		}
		if !forcedStdin {
			if tok == "/dev/stdin" || tok == "/dev/fd/0" {
				readsStdin = true
			} else {
				readsStdin = false
			}
		}
		break
	}
	if readsStdin && stmt != nil {
		for _, r := range stmt.Redirs {
			switch r.Op {
			case syntax.Hdoc, syntax.DashHdoc:
				if r.Hdoc != nil {
					raw := wordRawText(r.Hdoc)
					if r.Word != nil && r.Word.Lit() != "" {
						// Unquoted here-document: outer shell unescapes \$ before child runs.
						raw = strings.ReplaceAll(raw, `\$`, "$")
					}
					if strings.TrimSpace(raw) != "" {
						return raw, true
					}
				}
			case syntax.WordHdoc:
				if r.Word != nil {
					if text, isDyn := wordProject(r.Word); !isDyn && strings.TrimSpace(text) != "" {
						return text, true
					}
				}
			}
		}
	}
	return "", false
}
