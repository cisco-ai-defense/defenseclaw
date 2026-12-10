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
	"strconv"
	"strings"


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

// uncertainCommandContext captures bounded single-pass context over a parsed
// POSIX command so benign toolchain/developer conventions (user toolchain PATH
// prepends, local PYTHONPATH dirs, static helper prefixes) can be distinguished
// structurally from genuine hijacks without weakening security boundaries.
type uncertainCommandContext struct {
	cwd                         string
	effectiveCWD                string
	home                        string
	hasProtectedReach           bool
	hasPrivilegeOrExecContext   bool
	hasLocalChmod               bool
	hasDynamicChmod             bool
	chmodTargets                []string
	protectedOperands           []string
	hasProtectedWriteOperand    bool
	hasReadBuiltin              bool
	hasOnlyBenignCDAlias        bool
	hasAnyAlias                 bool
	hasNonBenignAlias           bool
	calledCommands              map[string]bool
	onlyPathAndCatQuotedHeredoc bool
	localVars                   map[string]string
	localVarDynamic             map[string]bool
	recursionDepth              int
}

const maxUncertainInlineRecursion = 3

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
	HasOrOperator  bool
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
		case "-o", "-or":
			spec.HasBooleanOr = true
			spec.HasOrOperator = true
			i++
		case "(", ")":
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
			for j < len(args) && (!isStatic(j) || (args[j] != ";" && args[j] != `\;` && args[j] != "+")) {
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

// ProtectedSurfaceReach is the unified, bounded lexical + normalized path
// reachability check shared across actionfacts, hookpaths, and gateway.
// It deliberately ignores null sinks (/dev/null, $null) and benign non-path
// wildcards so benign developer commands never false-trigger.
var uncertainUnquoteReplacer = strings.NewReplacer(`"`, "", `'`, "", `\`, "")

func ProtectedSurfaceReach(text, cwd, home string) (SurfaceScope, bool) {
	if text == "" {
		return SurfaceNone, false
	}
	lower := strings.ToLower(strings.ReplaceAll(text, `\`, "/"))
	// Strip single/double quotes and backslashes for quote-assembled spellings
	// such as ~/.ssh/"authorized_keys" or ~/.defense"claw"/config.yaml.
	unquoted := uncertainUnquoteReplacer.Replace(lower)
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

var safeStaticTemplatePrograms = map[string]bool{
	"ssh": true, "scp": true, "sftp": true, "rsync": true,
	"tmux": true, "git": true, "gh": true,
	"python3": true, "python": true,
	"docker": true, "kubectl": true, "helm": true,
	"tui": true, "dcx": true, "rd": true,
}

func canonicalBaseName(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, `\`, "/")
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		p = p[idx+1:]
	}
	return p
}

var safeMetadataReadOnlyProgs = map[string]bool{
	"wc": true, "stat": true, "file": true,
	"sha256sum": true, "shasum": true, "md5sum": true, "cksum": true,
	"ls": true, "basename": true, "dirname": true, "echo": true, "printf": true,
	"du": true, "readlink": true, "realpath": true,
	"test": true, "[": true, "[[": true, "true": true, "false": true,
}
