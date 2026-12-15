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
	"slices"
	"sort"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

// Canonical wrapper bounds (registered in caps_registry.go).
const (
	maxCanonicalWrapperDepth = 8
	maxNestedShellStrings    = 4
	MaxPrefixWrapperChain    = 32
	homeDirSentinel          = "\x00home"
)

// prefixWrapperPrograms is the single closed set of static prefix wrappers
// recognized across actionfacts, hookpaths, and gateway.
var prefixWrapperPrograms = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"nohup": true, "nice": true, "time": true, "timeout": true, "env": true, "command": true,
		"builtin": true, "sudo": true, "doas": true, "exec": true, "setsid": true, "stdbuf": true,
		"ionice": true, "taskset": true, "chrt": true, "flock": true, "caffeinate": true,
	}
})

var wrappedShellPrograms = sync.OnceValue(func() map[string]bool {
	return map[string]bool{
		"sh": true, "bash": true, "dash": true, "ksh": true, "zsh": true,
	}
})

var exactUnwrapExcluded = sync.OnceValue(func() map[string]bool { return map[string]bool{"builtin": true, "exec": true} })

var sudoSwitches = []string{
	"-E", "-H", "-n", "-P", "-S", "-b", "-k", "-i", "-s", "--preserve-env",
	"--set-home", "--non-interactive", "--stdin", "--background", "--login", "--shell",
}

type wrapperOptionSpec struct {
	switches         []string
	valued           []string
	prefixes         []string
	allowAssignments bool
	positional       bool
	positionalDigits bool
}

var canonicalWrapperSpecs = sync.OnceValue(func() map[string]wrapperOptionSpec {
	return map[string]wrapperOptionSpec{
		"nohup": {},
		"nice":  {valued: []string{"-n", "--adjustment"}, prefixes: []string{"--adjustment=", "-n"}},
		"time": {
			switches: []string{"-p", "-v", "-a", "-q", "--portability", "--verbose", "--append", "--quiet"},
			valued:   []string{"-f", "-o"},
			prefixes: []string{"--format=", "--output="},
		},
		"timeout": {
			switches:   []string{"--preserve-status", "--foreground", "-v", "--verbose"},
			valued:     []string{"-s", "-k"},
			prefixes:   []string{"--signal=", "--kill-after="},
			positional: true,
		},
		"command": {switches: []string{"-p"}},
		"sudo": {
			switches:         sudoSwitches,
			valued:           []string{"-u", "-g", "-p", "-C", "-T", "-h", "-D", "--chdir"},
			prefixes:         []string{"--user=", "--group=", "--prompt=", "--preserve-env=", "--host=", "--chdir=", "-D"},
			allowAssignments: true,
		},
		"doas":   {switches: []string{"-n"}, valued: []string{"-u"}},
		"exec":   {switches: []string{"-c", "-l"}, valued: []string{"-a"}},
		"setsid": {switches: []string{"-c", "-f", "-w", "--ctty", "--fork", "--wait"}},
		"stdbuf": {
			valued:   []string{"-i", "-o", "-e"},
			prefixes: []string{"-i", "-o", "-e", "--input=", "--output=", "--error="},
		},
		"ionice": {
			switches: []string{"-t", "--ignore"},
			valued:   []string{"-c", "-n", "--class", "--classdata"},
			prefixes: []string{"-c", "-n", "--class=", "--classdata="},
		},
		"taskset": {switches: []string{"-a", "-c", "--all-tasks", "--cpu-list"}, positional: true},
		"chrt": {
			switches: []string{
				"-a", "-b", "-d", "-f", "-i", "-o", "-r", "-R", "-v", "--all-tasks", "--batch",
				"--deadline", "--fifo", "--idle", "--other", "--rr", "--reset-on-fork", "--verbose",
			},
			valued:           []string{"-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"},
			positional:       true,
			positionalDigits: true,
		},
		"flock": {
			switches: []string{
				"-s", "-x", "-e", "-u", "-n", "-o", "-F", "--shared", "--exclusive", "--unlock",
				"--nonblock", "--nb", "--close", "--no-fork", "--verbose",
			},
			valued:     []string{"-w", "-E", "--timeout", "--wait", "--conflict-exit-code"},
			prefixes:   []string{"--timeout=", "--wait=", "--conflict-exit-code="},
			positional: true,
		},
		"caffeinate": {switches: []string{"-d", "-i", "-m", "-s", "-u"}, valued: []string{"-t", "-w"}},
	}
})

// PrefixWrapperProgram reports whether word (a path or basename) is in the
// closed set of static prefix wrappers.
func PrefixWrapperProgram(word string) bool { return prefixWrapperPrograms()[wrapperProgramName(word)] }
func isKnownWrapperName(name string) bool {
	return prefixWrapperPrograms()[name] || name == "busybox" || name == "toybox"
}

func wrapperProgramName(word string) string {
	if slash := strings.LastIndexByte(word, '/'); slash >= 0 {
		return word[slash+1:]
	}
	return word
}

// CanonicalWrapperResult is the output of single-pass AST/argv wrapper unwrapping.
type CanonicalWrapperResult struct {
	InnerArgv         []string
	InnerOffset       int
	Wrappers          []string
	EnvAssignments    []EnvAssign
	UnsetEnv          []string
	ChangedDir        bool
	DirTarget         string
	SplitString       bool
	ClearsEnv         bool
	Uncertain         bool
	UncertainReason   UncertainReason
	DynamicWrapperArg bool
}

func isPureContextNeutralWrapper(name string) bool {
	switch name {
	case "nohup", "nice", "time", "timeout", "setsid", "stdbuf", "ionice", "taskset", "chrt", "flock", "caffeinate":
		return true
	}
	return false
}

// UnwrapCanonicalWrapperArgv unwraps the closed set of static prefix wrappers
// directly on argv without byte-offset string rewriting.
func UnwrapCanonicalWrapperArgv(argv []string) CanonicalWrapperResult {
	res := CanonicalWrapperResult{InnerArgv: argv}
	if len(argv) == 0 {
		return res
	}
	const maxTotalCanonicalWrapperSteps = 128
	cur := argv
	offset := 0
	distinctWrappers := make(map[string]bool, maxCanonicalWrapperDepth)
	nonNeutralCount := 0
	for step := 0; step < maxTotalCanonicalWrapperSteps && len(cur) > 0; step++ {
		prog := canonicalBaseName(cur[0])
		if prog == "busybox" || prog == "toybox" {
			if len(distinctWrappers) >= maxCanonicalWrapperDepth || nonNeutralCount >= maxCanonicalWrapperDepth {
				break
			}
			if len(cur) > 1 && !strings.HasPrefix(cur[1], "-") {
				distinctWrappers[prog] = true
				nonNeutralCount++
				res.Wrappers = append(res.Wrappers, prog)
				offset++
				cur = cur[1:]
				continue
			}
			res.InnerArgv = cur
			res.InnerOffset = offset
			return res
		}
		if !prefixWrapperPrograms()[prog] {
			res.InnerArgv = cur
			res.InnerOffset = offset
			return res
		}
		if len(distinctWrappers) >= maxCanonicalWrapperDepth || (!isPureContextNeutralWrapper(prog) && nonNeutralCount >= maxCanonicalWrapperDepth) {
			break
		}
		var idx int
		switch prog {
		case "env":
			idx = unwrapEnvArgv(cur, &res)
		case "command", "builtin":
			var queryOnly bool
			idx, queryOnly = unwrapShellBuiltinWrapperArgv(prog, cur)
			if queryOnly {
				res.InnerArgv = cur
				res.InnerOffset = offset
				return res
			}
		default:
			idx = unwrapSpecWrapperArgv(prog, cur, &res)
		}
		distinctWrappers[prog] = true
		if !isPureContextNeutralWrapper(prog) {
			nonNeutralCount++
		}
		res.Wrappers = append(res.Wrappers, prog)
		if idx > len(cur) {
			idx = len(cur)
		}
		offset += idx
		cur = cur[idx:]
	}
	res.InnerArgv = cur
	res.InnerOffset = offset
	if (len(distinctWrappers) >= maxCanonicalWrapperDepth || nonNeutralCount >= maxCanonicalWrapperDepth || len(res.Wrappers) >= maxTotalCanonicalWrapperSteps) &&
		len(cur) > 0 && isKnownWrapperName(canonicalBaseName(cur[0])) {
		res.Uncertain = true
		res.UncertainReason = UncertainWrapperChain
	}
	return res
}

func unwrapEnvArgv(cur []string, res *CanonicalWrapperResult) int {
	idx := 1
	for idx < len(cur) {
		tok := cur[idx]
		if tok == "--" {
			idx++
			break
		}
		if tok == "-" || tok == "-i" || tok == "--ignore-environment" {
			res.ClearsEnv = true
			idx++
			continue
		}
		if !strings.HasPrefix(tok, "-") {
			break
		}
		if tok == "-u" || tok == "--unset" || (strings.HasPrefix(tok, "--u") && strings.HasPrefix("--unset", tok)) {
			if idx+1 < len(cur) {
				res.UnsetEnv = append(res.UnsetEnv, cur[idx+1])
			}
			idx = min(idx+2, len(cur))
			continue
		}
		if name, val, hasEq := strings.Cut(tok, "="); hasEq && strings.HasPrefix(name, "--u") && strings.HasPrefix("--unset", name) {
			res.UnsetEnv = append(res.UnsetEnv, val)
			idx++
			continue
		}
		if strings.HasPrefix(tok, "-u") && len(tok) > 2 {
			res.UnsetEnv = append(res.UnsetEnv, tok[2:])
			idx++
			continue
		}
		if strings.HasPrefix(tok, "--ig") && strings.HasPrefix("--ignore-environment", tok) {
			res.ClearsEnv = true
			idx++
			continue
		}
		if isEnvChdirFlag(tok) {
			res.ChangedDir = true
			if _, val, hasEq := strings.Cut(tok, "="); hasEq {
				res.DirTarget = val
				idx++
			} else if strings.HasPrefix(tok, "-C") && len(tok) > 2 {
				res.DirTarget = tok[2:]
				idx++
			} else if idx+1 < len(cur) {
				res.DirTarget = cur[idx+1]
				idx = min(idx+2, len(cur))
			} else {
				idx++
			}
			continue
		}
		if isEnvSplitStringFlag(tok) {
			var splitArg string
			var nextIdx int
			if _, val, hasEq := strings.Cut(tok, "="); hasEq {
				splitArg = val
				nextIdx = idx + 1
			} else if !strings.HasPrefix(tok, "--") && len(tok) > 2 && strings.IndexByte(tok, 'S') < len(tok)-1 {
				splitArg = tok[strings.IndexByte(tok, 'S')+1:]
				nextIdx = idx + 1
			} else {
				if idx+1 < len(cur) {
					splitArg = cur[idx+1]
				}
				nextIdx = min(idx+2, len(cur))
			}
			if !isSafeEnvSplitDisplayArg(splitArg) {
				res.SplitString = true
				res.Uncertain = true
				res.UncertainReason = UncertainDynamicDispatch
			}
			idx = nextIdx
			continue
		}
		if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'C') {
			if strings.ContainsRune(tok[1:], 'i') {
				res.ClearsEnv = true
			}
			res.ChangedDir = true
			if cPos := strings.IndexByte(tok, 'C'); cPos < len(tok)-1 {
				res.DirTarget = tok[cPos+1:]
				idx++
			} else if idx+1 < len(cur) {
				res.DirTarget = cur[idx+1]
				idx = min(idx+2, len(cur))
			} else {
				idx++
			}
			continue
		}
		idx++
	}
	return collectEnvAssignTokens(cur, idx, res)
}

func unwrapShellBuiltinWrapperArgv(prog string, cur []string) (int, bool) {
	idx := 1
	for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
		if cur[idx] == "--" {
			return idx + 1, false
		}
		if prog == "command" && strings.ContainsAny(cur[idx], "vV") {
			return 0, true
		}
		idx++
	}
	return idx, false
}

func unwrapSpecWrapperArgv(prog string, cur []string, res *CanonicalWrapperResult) int {
	spec := canonicalWrapperSpecs()[prog]
	idx := 1
	for idx < len(cur) && strings.HasPrefix(cur[idx], "-") {
		tok := cur[idx]
		if tok == "--" {
			idx++
			break
		}
		if prog == "exec" && tok == "-c" {
			res.ClearsEnv = true
		}
		if prog == "sudo" {
			if dir, step, ok := sudoChdirStep(cur, idx); ok {
				res.ChangedDir = true
				res.DirTarget = dir
				idx += step
				continue
			}
		}
		if wrapperArgvFlagTakesValue(prog, spec, tok) {
			idx = min(idx+2, len(cur))
			continue
		}
		idx++
	}
	if spec.positional && idx < len(cur) {
		idx++
	}
	if spec.allowAssignments {
		idx = collectEnvAssignTokens(cur, idx, res)
	}
	return idx
}

func sudoChdirStep(cur []string, idx int) (string, int, bool) {
	tok := cur[idx]
	if tok == "-D" || tok == "--chdir" {
		if idx+1 < len(cur) {
			return cur[idx+1], 2, true
		}
		return "", 1, true
	}
	if dir, ok := strings.CutPrefix(tok, "--chdir="); ok {
		return dir, 1, true
	}
	if dir, ok := strings.CutPrefix(tok, "-D"); ok && dir != "" {
		return dir, 1, true
	}
	return "", 0, false
}

func collectEnvAssignTokens(cur []string, idx int, res *CanonicalWrapperResult) int {
	for idx < len(cur) && isEnvAssignToken(cur[idx]) {
		k, v, _ := strings.Cut(cur[idx], "=")
		res.EnvAssignments = append(res.EnvAssignments, EnvAssign{
			Name:        k,
			RawValue:    v,
			DynamicName: strings.ContainsAny(k, "$`"),
		})
		idx++
	}
	return idx
}

func wrapperArgvFlagTakesValue(prog string, spec wrapperOptionSpec, flag string) bool {
	if strings.Contains(flag, "=") {
		return false
	}
	if slices.Contains(spec.valued, flag) {
		return true
	}
	switch prog {
	case "timeout":
		return flag == "--kill-after" || flag == "--signal"
	case "stdbuf":
		return flag == "--input" || flag == "--output" || flag == "--error"
	case "ionice":
		return flag == "-p" || flag == "-P" || flag == "-u"
	case "chrt":
		return flag == "-p" || flag == "--pid"
	case "sudo":
		return flag == "-r" || flag == "-t" || flag == "-U"
	case "doas":
		return flag == "-C"
	}
	return false
}

// UnwrapCanonicalWrapperCall unwraps static prefix wrappers directly on an
// already-parsed syntax.CallExpr.
func UnwrapCanonicalWrapperCall(call *syntax.CallExpr) CanonicalWrapperResult {
	if call == nil || len(call.Args) == 0 {
		return CanonicalWrapperResult{}
	}
	argv := make([]string, len(call.Args))
	expands := make([]bool, len(call.Args))
	for i, arg := range call.Args {
		w := projectPOSIXWord(arg)
		argv[i], expands[i] = w.Value, w.Expands
	}
	res := UnwrapCanonicalWrapperArgv(argv)
	consumed := len(argv) - len(res.InnerArgv)
	for i := 0; i < consumed && i < len(expands); i++ {
		if expands[i] {
			res.DynamicWrapperArg = true
			break
		}
	}
	return res
}

func isEnvChdirFlag(tok string) bool {
	if tok == "-C" || (strings.HasPrefix(tok, "-C") && len(tok) > 2) {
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

// PrefixWrapperRun records where a static prefix wrapper chain hands off
// execution and what context changes it performs.
type PrefixWrapperRun struct {
	Index             int
	Dir               string
	DirUnknown        bool
	ChangesResolution bool
	Length            int
	Neutral           int
}

func (r PrefixWrapperRun) PastWrapperBound() bool {
	return r.Neutral > InlineChainWrappers || r.Length-r.Neutral > MaxWrapperDepth
}

func (r PrefixWrapperRun) ReadsMore() bool {
	return r.Length-r.Neutral < MaxPrefixWrapperChain && r.Neutral <= InlineChainWrappers
}

func (r *PrefixWrapperRun) Count(program string) {
	r.Length++
	if _, contextNeutral := posixContextNeutralWrappers()[program]; contextNeutral {
		r.Neutral++
	}
}

func (run *PrefixWrapperRun) setDir(dir string) bool {
	if dir == "" {
		return false
	}
	if run.Dir != "" && !strings.HasPrefix(dir, "/") && !strings.HasPrefix(dir, homeDirSentinel) {
		dir = strings.TrimRight(run.Dir, "/") + "/" + dir
	}
	run.Dir = dir
	return true
}

// StaticPrefixWrapperChild reads a chain of static prefix wrappers from words.
func StaticPrefixWrapperChild(words []string, static []bool) (PrefixWrapperRun, bool) {
	if len(words) == 0 || len(static) != len(words) {
		return PrefixWrapperRun{}, false
	}
	value := func(at int) (string, bool) {
		if at >= len(words) {
			return "", false
		}
		return words[at], static[at]
	}
	var run PrefixWrapperRun
	index := 0
	for run.ReadsMore() {
		name, ok := value(index)
		if !ok || name == "" {
			break
		}
		next, known := wrapperChildIndex(wrapperProgramName(name), value, len(words), index, &run)
		if !known {
			break
		}
		index = next
	}
	if index == 0 {
		return PrefixWrapperRun{}, false
	}
	run.Index = index
	return run, true
}

// WrapperChildIndex returns the child program word index behind static prefix
// wrappers, unbuffer, chroot, nsenter, or xargs, or -1 if none.
func WrapperChildIndex(argv []string, static []bool) int {
	if len(argv) == 0 || len(static) != len(argv) {
		return -1
	}
	if run, ok := StaticPrefixWrapperChild(argv, static); ok {
		return wrapperChildProgram(argv, static, run.Index)
	}
	switch commandProgram(argv[0]) {
	case "unbuffer":
		if len(argv) > 2 && argv[1] == "-p" {
			return 2
		}
		if len(argv) > 1 && !strings.HasPrefix(argv[1], "-") {
			return 1
		}
	case "chroot", "nsenter":
		if child, known := rootWrapperChild(argv); known {
			return wrapperChildProgram(argv, static, child)
		}
	case "xargs":
		if start, _, known := XargsProgram(argv); known {
			return wrapperChildProgram(argv, static, start)
		}
	}
	return -1
}

func rootWrapperChild(argv []string) (int, bool) {
	if len(argv) == 0 {
		return 0, false
	}
	switch commandProgram(argv[0]) {
	case "chroot":
		if parsed := parseChrootInvocation(argv); parsed.complete && parsed.childIndex > 0 {
			return parsed.childIndex, true
		}
	case "nsenter":
		if parsed := parseNSEnterInvocation(argv); parsed.childKnown {
			return parsed.childIndex, true
		}
	}
	return 0, false
}

func wrapperChildProgram(argv []string, static []bool, index int) int {
	if index <= 0 || index >= len(argv) || !static[index] || strings.HasPrefix(argv[index], "-") {
		return -1
	}
	return index
}

// ExactWrapperChild returns the child program and argv run with unchanged argv
// through a chain of exact static prefix wrappers on command.
func ExactWrapperChild(command CommandFact) (program string, argv []string, ok bool) {
	if len(command.Arguments) != len(command.Argv) {
		return "", nil, false
	}
	static := make([]bool, len(command.Arguments))
	for i, argument := range command.Arguments {
		static[i] = !argument.Expands
	}
	for i, word := range command.Argv {
		if wrapperProgramName(word) == "flock" && slices.ContainsFunc(command.Argv[i+1:], func(arg string) bool {
			return arg == "-c" || arg == "--command" || strings.HasPrefix(arg, "--command=")
		}) {
			return "", nil, false
		}
	}
	index, exact := exactWrapperChildIndex(command.Argv, static)
	if !exact {
		return "", nil, false
	}
	return commandProgram(command.Argv[index]), cloneSlice(command.Argv[index:]), true
}

func exactWrapperChild(args []*syntax.Word) (int, bool) {
	if _, shell := flockShellString(args); shell {
		return 0, false
	}
	words := make([]string, len(args))
	static := make([]bool, len(args))
	for i, arg := range args {
		word := projectPOSIXWord(arg)
		words[i], static[i] = word.Value, !word.Expands
	}
	return exactWrapperChildIndex(words, static)
}

func exactWrapperChildIndex(words []string, static []bool) (int, bool) {
	if len(words) != len(static) {
		return 0, false
	}
	value := func(at int) (string, bool) {
		if at >= len(words) {
			return "", false
		}
		return words[at], static[at]
	}
	var run PrefixWrapperRun
	index := 0
	for index < len(words) && run.ReadsMore() {
		word, isStatic := value(index)
		if !isStatic || word == "" || strings.HasPrefix(word, "-") {
			return 0, false
		}
		name := wrapperProgramName(word)
		if !prefixWrapperPrograms()[name] {
			if index == 0 || wrappedShellPrograms()[name] || run.Dir != "" || run.DirUnknown ||
				name == "chroot" || name == "nsenter" || exactChainNamesOtherProgram(words[:index]) {
				return 0, false
			}
			return index, true
		}
		if exactUnwrapExcluded()[name] || (name == "command" && index != 0) {
			return 0, false
		}
		next, known := wrapperChildIndex(name, value, len(words), index, &run)
		if !known || next <= index {
			return 0, false
		}
		index = next
	}
	return 0, false
}

func exactChainNamesOtherProgram(words []string) bool {
	for _, word := range words {
		if strings.HasPrefix(word, "-") {
			continue
		}
		if name, _, assigned := strings.Cut(word, "="); assigned {
			switch name {
			case "PATH", "IFS", "ENV", "BASH_ENV":
				return true
			}
		}
	}
	return false
}

func exactWrapperProgramPath(word, name string) bool {
	if !strings.Contains(word, "/") {
		return true
	}
	if name == "command" || name == "builtin" || name == "exec" {
		return false
	}
	return word == "/usr/bin/"+name || word == "/bin/"+name ||
		word == "/usr/sbin/"+name || word == "/sbin/"+name
}

func wrapperChildIndex(name string, value func(int) (string, bool), count, index int, run *PrefixWrapperRun) (int, bool) {
	next, known := wrapperChildIndexOf(name, value, count, index, run)
	if known {
		run.Count(name)
	}
	return next, known
}

// wrapperChildIndexOf advances past one static prefix wrapper at index using
// canonicalWrapperSpecs (also used directly by unmodeled_bindings.go).
func wrapperChildIndexOf(name string, value func(int) (string, bool), count, index int, run *PrefixWrapperRun) (int, bool) {
	next := index + 1
	parseOptions := func(spec wrapperOptionSpec) bool {
		for {
			arg, static := value(next)
			if !static {
				return false
			}
			switch {
			case arg == "--":
				next++
				return true
			case slices.Contains(spec.switches, arg), clusteredSwitches(arg, spec.switches):
				next++
			case slices.Contains(spec.valued, arg):
				if _, static := value(next + 1); !static {
					return false
				}
				next += 2
			case hasAnyPrefix(arg, spec.prefixes):
				next++
			case strings.HasPrefix(arg, "-"):
				return false
			case spec.allowAssignments && strings.Contains(arg, "=") && !strings.HasPrefix(arg, "="):
				if variable, _, _ := strings.Cut(arg, "="); resolutionVariable(variable) {
					run.ChangesResolution = true
				}
				next++
			default:
				return true
			}
		}
	}
	var known bool
	switch name {
	case "env":
		known = envOptions(value, &next, run)
	case "builtin":
		child, static := value(next)
		known = static && (child == "command" || child == "exec")
	case "nice":
		known = parseOptions(canonicalWrapperSpecs()["nice"])
		if !known {
			if arg, static := value(next); static && len(arg) > 1 && arg[0] == '-' && strings.Trim(arg[1:], "0123456789") == "" {
				next++
				known = parseOptions(wrapperOptionSpec{valued: []string{"-n"}, prefixes: []string{"--adjustment="}})
			}
		}
	case "sudo":
		before := next
		known = parseOptions(canonicalWrapperSpecs()["sudo"])
		for at := before; at < next; at++ {
			arg, _ := value(at)
			if arg == "-D" || arg == "--chdir" {
				if dir, static := value(at + 1); static {
					run.setDir(dir)
				}
			} else if dir, found := strings.CutPrefix(arg, "--chdir="); found {
				run.setDir(dir)
			} else if dir, found := strings.CutPrefix(arg, "-D"); found && dir != "" {
				run.setDir(dir)
			}
			if arg == "-i" || arg == "--login" ||
				(clusteredSwitches(arg, sudoSwitches) && strings.ContainsRune(arg[1:], 'i')) {
				run.DirUnknown = true
			}
		}
	default:
		spec, exists := canonicalWrapperSpecs()[name]
		if !exists {
			return 0, false
		}
		known = parseOptions(spec)
		if known && spec.positional {
			arg, static := value(next)
			if !static || arg == "" || strings.HasPrefix(arg, "-") ||
				(spec.positionalDigits && strings.Trim(arg, "0123456789") != "") {
				known = false
			} else {
				next++
			}
		}
	}
	if !known || next >= count {
		return 0, false
	}
	return next, true
}

func clusteredSwitches(arg string, switches []string) bool {
	if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	for _, letter := range arg[1:] {
		if !slices.Contains(switches, "-"+string(letter)) {
			return false
		}
	}
	return true
}

func envOptions(value func(int) (string, bool), next *int, run *PrefixWrapperRun) bool {
	chdir := run.setDir
	for {
		arg, static := value(*next)
		if !static {
			return false
		}
		switch {
		case arg == "--":
			*next++
			return true
		case arg == "-i" || arg == "-" || arg == "--ignore-environment" || arg == "-0" || arg == "--null" || arg == "-v" || arg == "--debug":
			*next++
		case arg == "-u" || arg == "--unset":
			if _, static := value(*next + 1); !static {
				return false
			}
			*next += 2
		case strings.HasPrefix(arg, "--unset=") || (strings.HasPrefix(arg, "-u") && len(arg) > 2):
			*next++
		case arg == "-C" || arg == "--chdir":
			dir, static := value(*next + 1)
			if !static || !chdir(dir) {
				return false
			}
			*next += 2
		case strings.HasPrefix(arg, "--chdir="):
			if !chdir(strings.TrimPrefix(arg, "--chdir=")) {
				return false
			}
			*next++
		case strings.HasPrefix(arg, "-C") && len(arg) > 2:
			if !chdir(arg[2:]) {
				return false
			}
			*next++
		case len(arg) > 2 && arg[0] == '-' && arg[1] != '-':
			at := 1
			for at < len(arg) && (arg[at] == 'i' || arg[at] == '0' || arg[at] == 'v') {
				at++
			}
			if at == len(arg) {
				*next++
				continue
			}
			if at == 1 || (arg[at] != 'u' && arg[at] != 'C') {
				return false
			}
			option, rest := arg[at], arg[at+1:]
			if rest == "" {
				var ok bool
				if rest, ok = value(*next + 1); !ok {
					return false
				}
				*next++
			}
			if option == 'C' && !chdir(rest) {
				return false
			}
			*next++
		case strings.HasPrefix(arg, "-"):
			return false
		case strings.Contains(arg, "=") && !strings.HasPrefix(arg, "="):
			if variable, _, _ := strings.Cut(arg, "="); resolutionVariable(variable) {
				run.ChangesResolution = true
			}
			*next++
		default:
			return true
		}
	}
}

func runuserStaticChildIndex(word func(int) (string, bool), start, count int) (int, bool) {
	i := start + 1
	userSeen := false
	for i < count {
		value, static := word(i)
		if !static || value == "" {
			return 0, false
		}
		if value == "--" {
			i++
			break
		}
		if !strings.HasPrefix(value, "-") {
			break
		}
		switch {
		case value == "-u" || value == "--user":
			i++
			user, static := word(i)
			if !static || user == "" || strings.HasPrefix(user, "-") {
				return 0, false
			}
			userSeen = true
		case (strings.HasPrefix(value, "-u") && len(value) > 2) || (strings.HasPrefix(value, "--user=") && len(value) > len("--user=")):
			userSeen = true
		case value == "-g" || value == "--group" || value == "-G" || value == "--supp-group":
			i++
			group, static := word(i)
			if !static || group == "" || strings.HasPrefix(group, "-") {
				return 0, false
			}
		case (strings.HasPrefix(value, "--group=") && len(value) > len("--group=")) ||
			(strings.HasPrefix(value, "--supp-group=") && len(value) > len("--supp-group=")):
		default:
			return 0, false
		}
		i++
	}
	if !userSeen || i >= count {
		return 0, false
	}
	child, static := word(i)
	return i, static && child != "" && !strings.HasPrefix(child, "-") && !strings.Contains(child, "=")
}

func resolutionVariable(name string) bool {
	switch name {
	case "PATH", "IFS", "ENV", "BASH_ENV":
		return true
	}
	return strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_")
}

func hasAnyPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) && len(value) > len(prefix) {
			return true
		}
	}
	return false
}

func envFlagClusterBefore(word string, option byte) bool {
	if len(word) < 3 || word[0] != '-' || word[1] == '-' || word[len(word)-1] != option {
		return false
	}
	for _, flag := range word[1 : len(word)-1] {
		if flag != 'i' && flag != '0' && flag != 'v' {
			return false
		}
	}
	return true
}

func posixSingleQuoted(value string) string {
	return "\x27" + strings.ReplaceAll(value, "\x27", "\x27\\\x27\x27") + "\x27"
}

func wrapperDirWord(dir string) string {
	if rest, home := strings.CutPrefix(dir, homeDirSentinel); home {
		if rest == "" {
			return "\"$HOME\""
		}
		return "\"$HOME\"" + posixSingleQuoted(rest)
	}
	return posixSingleQuoted(dir)
}

func wrapperHomeDirWord(args []*syntax.Word, at int) (string, bool) {
	if at > 0 {
		if option := projectPOSIXWord(args[at-1]); !option.Expands && (option.Value == "-C" || option.Value == "--chdir" ||
			envFlagClusterBefore(option.Value, 'C')) {
			if rest, home := homeSpelledDir(args[at], ""); home {
				return homeDirSentinel + rest, true
			}
		}
	}
	options := []string{"--chdir=", "-C"}
	if len(args[at].Parts) > 0 {
		if lit, isLit := args[at].Parts[0].(*syntax.Lit); isLit && envFlagClusterBefore(lit.Value, 'C') {
			options = append(options, lit.Value)
		}
	}
	for _, option := range options {
		if rest, home := homeSpelledDir(args[at], option); home {
			return option + homeDirSentinel + rest, true
		}
	}
	return "", false
}

func homeSpelledDir(word *syntax.Word, option string) (string, bool) {
	if word == nil || len(word.Parts) == 0 {
		return "", false
	}
	parts := word.Parts
	var rest strings.Builder
	lit, isLit := parts[0].(*syntax.Lit)
	if option == "" && isLit && (lit.Value == "~" || strings.HasPrefix(lit.Value, "~/")) {
		rest.WriteString(unquotePOSIXLiteral(lit.Value[1:], false))
		parts = parts[1:]
	} else {
		if option != "" {
			if !isLit || lit.Value != option || len(parts) < 2 {
				return "", false
			}
			parts = parts[1:]
		}
		switch typed := parts[0].(type) {
		case *syntax.ParamExp:
			if !plainHomeParameter(typed) {
				return "", false
			}
		case *syntax.DblQuoted:
			if typed.Dollar || len(typed.Parts) == 0 || !plainHomeParameter(typed.Parts[0]) {
				return "", false
			}
			for _, nested := range typed.Parts[1:] {
				value, expands := projectPOSIXDoubleQuotedPart(nested)
				if expands {
					return "", false
				}
				rest.WriteString(value)
			}
		default:
			return "", false
		}
		parts = parts[1:]
	}
	for _, part := range parts {
		value, _, expands := projectPOSIXWordPart(part)
		if expands {
			return "", false
		}
		rest.WriteString(value)
	}
	if text := rest.String(); text == "" || strings.HasPrefix(text, "/") {
		return text, true
	}
	return "", false
}

func shellOptionsString(args []*syntax.Word, at int) (int, bool) {
	if at >= len(args) {
		return 0, false
	}
	if name := projectPOSIXWord(args[at]); name.Expands || !wrappedShellPrograms()[wrapperProgramName(name.Value)] {
		return 0, false
	}
	return shellOptionsAfter(args, at)
}

func shellOptionsAfter(args []*syntax.Word, at int) (int, bool) {
	static := func(i int) (string, bool) {
		if i >= len(args) {
			return "", false
		}
		word := projectPOSIXWord(args[i])
		return word.Value, !word.Expands
	}
	command, noexec := false, false
	for i := at + 1; i < len(args); i++ {
		word, ok := static(i)
		if !ok {
			return 0, false
		}
		switch {
		case word == "--" || word == "-":
			if !command || i+1 >= len(args) {
				return 0, false
			}
			return i + 1, !noexec
		case word == "--rcfile" || word == "--init-file":
			i++
			if _, ok := static(i); !ok {
				return 0, false
			}
		case strings.HasPrefix(word, "--"):
			switch word {
			case "--login", "--noprofile", "--norc", "--posix", "--noediting", "--restricted", "--verbose":
			default:
				return 0, false
			}
		case len(word) > 1 && (word[0] == '-' || word[0] == '+'):
			set := word[0] == '-'
			var values []rune
			for _, flag := range word[1:] {
				switch {
				case flag == 'c':
					if word[0] != '-' {
						return 0, false
					}
					command = true
				case flag == 'n':
					noexec = set
				case flag == 'o' || flag == 'O':
					values = append(values, flag)
				case (flag >= 'a' && flag <= 'z') || (flag >= 'A' && flag <= 'Z'):
				default:
					return 0, false
				}
			}
			for _, flag := range values {
				i++
				value, ok := static(i)
				if !ok {
					return 0, false
				}
				if flag == 'o' && value == "noexec" {
					noexec = set
				}
			}
		default:
			if !command {
				return 0, false
			}
			if first, _ := static(at + 1); i == at+2 && first == "-c" {
				return 0, false
			}
			return i, !noexec
		}
	}
	return 0, false
}

func plainShellString(args []*syntax.Word, at int) (int, bool) {
	if at+2 >= len(args) {
		return 0, false
	}
	name, option := projectPOSIXWord(args[at]), projectPOSIXWord(args[at+1])
	if name.Expands || option.Expands || option.Value != "-c" || !wrappedShellPrograms()[wrapperProgramName(name.Value)] {
		return 0, false
	}
	return at + 2, true
}

func flockShellString(args []*syntax.Word) (int, bool) {
	value := func(at int) (string, bool) {
		if at >= len(args) {
			return "", false
		}
		word := projectPOSIXWord(args[at])
		return word.Value, !word.Expands
	}
	var run PrefixWrapperRun
	index := 0
	for index < len(args) && run.ReadsMore() {
		word, static := value(index)
		if !static || word == "" {
			return 0, false
		}
		name := wrapperProgramName(word)
		next, known := wrapperChildIndex(name, value, len(args), index, &run)
		if !known || run.Dir != "" || run.DirUnknown {
			return 0, false
		}
		if name == "flock" {
			option, static := value(next)
			if static && (option == "-c" || option == "--command") && next+2 == len(args) {
				return next + 1, true
			}
			return 0, false
		}
		index = next
	}
	return 0, false
}

func wrappedWriterRun(args []*syntax.Word, anyProgram bool) (PrefixWrapperRun, bool) {
	index := 0
	for index < len(args) && vanishingWord(args[index]) {
		index++
	}
	value := func(at int) (string, bool) {
		if at >= len(args) {
			return "", false
		}
		if dir, home := wrapperHomeDirWord(args, at); home {
			return dir, true
		}
		word := projectPOSIXWord(args[at])
		return word.Value, !word.Expands
	}
	var run PrefixWrapperRun
	for index < len(args) && run.ReadsMore() {
		word, static := value(index)
		if !static {
			if next, ok := value(index + 1); anyProgram && ok && next != "" && !strings.HasPrefix(next, "-") {
				run.Count("")
				index++
				continue
			}
			return PrefixWrapperRun{}, false
		}
		if word == "" || (anyProgram && strings.HasPrefix(word, "-")) {
			return PrefixWrapperRun{}, false
		}
		name := wrapperProgramName(word)
		if wrappedShellPrograms()[name] || (anyProgram && !prefixWrapperPrograms()[name]) ||
			(!anyProgram && (dynamicOperandPrograms[name] || name == "rsync")) {
			run.Index = index
			return run, true
		}
		next, known := wrapperChildIndex(name, value, len(args), index, &run)
		if !known {
			return PrefixWrapperRun{}, false
		}
		index = next
	}
	return PrefixWrapperRun{}, false
}

func wrapperUserBindings(command string, args []*syntax.Word, upto, program int) string {
	if len(args) == 0 {
		return ""
	}
	static := func(at int) (string, bool) {
		if at >= len(args) {
			return "", false
		}
		word := projectPOSIXWord(args[at])
		return word.Value, !word.Expands
	}
	first, ok := static(0)
	env := ok && wrapperProgramName(first) == "env"
	name, ok := static(program)
	zsh := ok && wrapperProgramName(name) == "zsh"
	bindings := make(map[string]string, len(simpleUserNames))
	unset := func(name string) {
		if !slices.Contains(simpleUserNames, name) {
			return
		}
		if zsh {
			delete(bindings, name)
		} else {
			bindings[name] = name + "="
		}
	}
	for at := 1; at < min(upto, program); at++ {
		value, ok := static(at)
		if !ok {
			continue
		}
		if env {
			switch {
			case value == "-i" || value == "--ignore-environment" || value == "-":
				for _, name := range simpleUserNames {
					unset(name)
				}
				continue
			case value == "-u" || value == "--unset":
				at++
				if name, ok := static(at); ok && at < min(upto, program) {
					unset(name)
				}
				continue
			case strings.HasPrefix(value, "--unset="):
				unset(strings.TrimPrefix(value, "--unset="))
				continue
			case strings.HasPrefix(value, "-u") && !strings.HasPrefix(value, "--") && len(value) > 2:
				unset(value[2:])
				continue
			}
		}
		if name, _, cut := strings.Cut(value, "="); cut && slices.Contains(simpleUserNames, name) {
			start, end := int(args[at].Pos().Offset()), int(args[at].End().Offset())
			if start >= 0 && end >= start && end <= len(command) {
				bindings[name] = command[start:end]
			}
		}
	}
	var kept strings.Builder
	for _, name := range simpleUserNames {
		if text, ok := bindings[name]; ok {
			kept.WriteString(text + " ")
		}
	}
	return kept.String()
}

// ============================================================================
// Single-Pass AST Canonical Wrapper Engine
// ============================================================================

// CanonicalASTWrapperPlan holds a single parsed POSIX AST and lazily computes
// and caches each canonical wrapper projection on demand without re-parsing.
type CanonicalASTWrapperPlan struct {
	File   *syntax.File
	source string

	exactDone         bool
	exact             string
	hasExact          bool
	exactRunsSudoCurl bool

	writerDone bool
	writer     string
	hasWriter  bool

	anyProgramDone bool
	anyProgram     string
	hasAnyProgram  bool

	raiseOnlyDone      bool
	raiseOnly          string
	raiseOnlyDir       string
	hasRaiseOnly       bool
	raiseOnlyUnmodeled bool

	bareExecDone bool
	bareExec     string
	hasBareExec  bool

	loginShellDone bool
	loginShell     string
	hasLoginShell  bool
}

func (p *CanonicalASTWrapperPlan) ExactTwin() (string, bool, bool) {
	if p == nil || p.File == nil {
		return "", false, false
	}
	if !p.exactDone {
		p.exactDone = true
		p.exact, p.hasExact, p.exactRunsSudoCurl = unwrapCanonicalExactFile(p.File, p.source)
	}
	return p.exact, p.hasExact, p.exactRunsSudoCurl
}

func (p *CanonicalASTWrapperPlan) WriterTwin() (string, bool) {
	if p == nil || p.File == nil {
		return "", false
	}
	if !p.writerDone {
		p.writerDone = true
		p.writer, p.hasWriter = unwrapCanonicalTwinFile(p.File, p.source, 0, false)
	}
	return p.writer, p.hasWriter
}

func (p *CanonicalASTWrapperPlan) AnyProgramTwin() (string, bool) {
	if p == nil || p.File == nil {
		return "", false
	}
	if !p.anyProgramDone {
		p.anyProgramDone = true
		p.anyProgram, p.hasAnyProgram = unwrapCanonicalTwinFile(p.File, p.source, 0, true)
	}
	return p.anyProgram, p.hasAnyProgram
}

func (p *CanonicalASTWrapperPlan) RaiseOnlyTwin() (twin, dir string, ok, unmodeled bool) {
	if p == nil || p.File == nil {
		return "", "", false, false
	}
	if !p.raiseOnlyDone {
		p.raiseOnlyDone = true
		p.raiseOnly, p.raiseOnlyDir, p.hasRaiseOnly, p.raiseOnlyUnmodeled = unwrapCanonicalRaiseOnlyFile(p.File, p.source)
	}
	return p.raiseOnly, p.raiseOnlyDir, p.hasRaiseOnly, p.raiseOnlyUnmodeled
}

func (p *CanonicalASTWrapperPlan) BareExecTwin() (string, bool) {
	if p == nil || p.File == nil {
		return "", false
	}
	if !p.bareExecDone {
		p.bareExecDone = true
		p.bareExec, p.hasBareExec = unwrapCanonicalBareExecFile(p.File, p.source)
	}
	return p.bareExec, p.hasBareExec
}

func (p *CanonicalASTWrapperPlan) LoginShellTwin() (string, bool) {
	if p == nil || p.File == nil {
		return "", false
	}
	if !p.loginShellDone {
		p.loginShellDone = true
		p.loginShell, p.hasLoginShell = unwrapCanonicalLoginShellFile(p.File, p.source)
	}
	return p.loginShell, p.hasLoginShell
}

type astSpanEdit struct {
	start, end int
	text       string
}

func applyASTEdits(source string, edits []astSpanEdit) (string, bool) {
	if len(edits) == 0 {
		return "", false
	}
	if len(edits) > 1 {
		sort.SliceStable(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	}
	var out strings.Builder
	out.Grow(len(source))
	last := 0
	for _, change := range edits {
		if change.start < last {
			return "", false
		}
		out.WriteString(source[last:change.start])
		out.WriteString(change.text)
		last = change.end
	}
	out.WriteString(source[last:])
	return out.String(), true
}

func isShellTokenDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '<', '>', '{', '}':
		return true
	}
	return false
}

// mayContainPOSIXWrapper is a sound zero-allocation fast-path pre-check. Plain
// unquoted commands with no wrapper, shell, or runuser token skip parsing.
func mayContainPOSIXWrapper(command string) bool {
	if !strings.ContainsAny(command, " \t") {
		return false
	}
	if strings.ContainsAny(command, "$`\\'\"") {
		return true
	}
	for i := 0; i < len(command); {
		for i < len(command) && isShellTokenDelim(command[i]) {
			i++
		}
		start := i
		for i < len(command) && !isShellTokenDelim(command[i]) {
			i++
		}
		if start < i {
			tok := wrapperProgramName(command[start:i])
			if prefixWrapperPrograms()[tok] || wrappedShellPrograms()[tok] || tok == "runuser" {
				return true
			}
		}
	}
	return false
}

func parseForWrapper(command string) (*syntax.File, bool) {
	if !mayContainPOSIXWrapper(command) {
		return nil, false
	}
	return shellparse.Parse(command)
}

// UnwrapCanonicalWrapperCommand parses command at most once (skipping parse on
// plain non-wrapped commands) and returns a lazy CanonicalASTWrapperPlan.
func UnwrapCanonicalWrapperCommand(command string) (plan *CanonicalASTWrapperPlan) {
	defer func() {
		if recover() != nil {
			plan = &CanonicalASTWrapperPlan{}
		}
	}()
	file, parsed := parseForWrapper(command)
	if !parsed {
		return &CanonicalASTWrapperPlan{}
	}
	return &CanonicalASTWrapperPlan{File: file, source: command}
}

// UnwrapCanonicalWrapper attaches a lazy CanonicalASTWrapperPlan directly to an
// already-parsed syntax.File without re-parsing source.
func UnwrapCanonicalWrapper(file *syntax.File, source string) *CanonicalASTWrapperPlan {
	return &CanonicalASTWrapperPlan{File: file, source: source}
}

func unwrapCanonicalExactFile(file *syntax.File, command string) (twin string, ok, runsSudoCurl bool) {
	defer func() {
		if recover() != nil {
			twin, ok, runsSudoCurl = "", false, false
		}
	}()
	var redirectedOutput *syntax.CallExpr
	singleDirectCall := false
	if len(file.Stmts) == 1 {
		stmt := file.Stmts[0]
		if call, direct := stmt.Cmd.(*syntax.CallExpr); direct {
			singleDirectCall = true
			if !stmt.Background && len(stmt.Redirs) == 1 &&
				(stmt.Redirs[0].Op == syntax.RdrOut || stmt.Redirs[0].Op == syntax.AppOut) &&
				!projectPOSIXWord(stmt.Redirs[0].Word).Expands {
				redirectedOutput = call
			}
		}
	}
	var defined map[string]int
	var deferred map[*syntax.CallExpr]bool
	for _, stmt := range file.Stmts {
		decl, isDecl := stmt.Cmd.(*syntax.FuncDecl)
		if !isDecl || decl.Name == nil {
			continue
		}
		if defined == nil {
			defined = make(map[string]int)
			deferred = make(map[*syntax.CallExpr]bool)
		}
		if at, found := defined[decl.Name.Value]; !found || int(stmt.Pos().Offset()) < at {
			defined[decl.Name.Value] = int(stmt.Pos().Offset())
		}
		syntax.Walk(decl.Body, func(node syntax.Node) bool {
			if call, isCall := node.(*syntax.CallExpr); isCall {
				deferred[call] = true
			}
			return true
		})
	}
	var plainOutput map[*syntax.CallExpr]bool
	if len(file.Stmts) > 1 {
		for _, stmt := range file.Stmts {
			call, direct := stmt.Cmd.(*syntax.CallExpr)
			if !direct || len(stmt.Redirs) != 0 || len(call.Args) == 0 {
				continue
			}
			index, exact := exactWrapperChild(call.Args)
			if !exact || projectPOSIXWord(call.Args[0]).Value != "command" {
				continue
			}
			child := projectPOSIXWord(call.Args[index])
			if child.Expands || (child.Value != "echo" && child.Value != "printf") {
				continue
			}
			if child.Value == "printf" && (len(call.Args) != index+3 || projectPOSIXWord(call.Args[index+1]).Value != "%s") {
				continue
			}
			if !slices.ContainsFunc(call.Args[index+1:], func(arg *syntax.Word) bool { return projectPOSIXWord(arg).Expands }) {
				if plainOutput == nil {
					plainOutput = make(map[*syntax.CallExpr]bool)
				}
				plainOutput[call] = true
			}
		}
	}
	var edits []astSpanEdit
	syntax.Walk(file, func(node syntax.Node) bool {
		if timed, isTime := node.(*syntax.TimeClause); isTime && timed.Stmt != nil {
			start, end := int(timed.Pos().Offset()), int(timed.Stmt.Pos().Offset())
			if start >= 0 && end > start && end <= len(command) {
				edits = append(edits, astSpanEdit{start: start, end: end})
			}
			return true
		}
		call, isCall := node.(*syntax.CallExpr)
		if !isCall || len(call.Assigns) != 0 {
			return true
		}
		if defined != nil && len(call.Args) != 0 {
			first := projectPOSIXWord(call.Args[0])
			if at, found := defined[first.Value]; found && !first.Expands && (deferred[call] || at < int(call.Pos().Offset())) {
				return true
			}
		}
		if plainOutput != nil && plainOutput[call] {
			return true
		}
		index, exact := exactWrapperChild(call.Args)
		if !exact {
			return true
		}
		child := commandProgram(projectPOSIXWord(call.Args[index]).Value)
		if (child == "echo" || child == "printf") && redirectedOutput != call && slices.ContainsFunc(call.Args[:index], func(word *syntax.Word) bool {
			name := wrapperProgramName(projectPOSIXWord(word).Value)
			return prefixWrapperPrograms()[name] && name != "command"
		}) {
			return true
		}
		if singleDirectCall && child == "curl" && slices.ContainsFunc(call.Args[:index], func(word *syntax.Word) bool {
			return wrapperProgramName(projectPOSIXWord(word).Value) == "sudo"
		}) {
			runsSudoCurl = true
		}
		start, end := int(call.Args[0].Pos().Offset()), int(call.Args[index].Pos().Offset())
		if start >= 0 && end > start && end <= len(command) {
			edits = append(edits, astSpanEdit{start: start, end: end})
		}
		return true
	})
	twin, ok = applyASTEdits(command, edits)
	return twin, ok, runsSudoCurl
}

func unwrapCanonicalTwinFile(file *syntax.File, command string, depth int, anyProgram bool) (twin string, ok bool) {
	defer func() {
		if recover() != nil {
			twin, ok = "", false
		}
	}()
	var edits []astSpanEdit
	replace := func(from, to syntax.Pos, text string) {
		start, end := int(from.Offset()), int(to.Offset())
		if start >= 0 && end >= start && end <= len(command) && (end > start || text != "") {
			edits = append(edits, astSpanEdit{start: start, end: end, text: text})
		}
	}
	nested := func(word *syntax.Word) {
		if depth >= maxNestedShellStrings {
			return
		}
		value := projectPOSIXWord(word)
		if value.Expands {
			return
		}
		innerFile, parsed := parseForWrapper(value.Value)
		if !parsed {
			return
		}
		if body, changed := unwrapCanonicalTwinFile(innerFile, value.Value, depth+1, anyProgram); changed && body != value.Value {
			replace(word.Pos(), word.End(), posixSingleQuoted(body))
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.TimeClause:
			if typed.Stmt == nil {
				return true
			}
			if call, isCall := typed.Stmt.Cmd.(*syntax.CallExpr); isCall {
				if _, writer := wrappedWriterRun(call.Args, anyProgram); writer {
					replace(typed.Pos(), typed.Stmt.Pos(), "")
				}
			}
		case *syntax.CallExpr:
			if cmdIdx, ok := flockShellString(typed.Args); ok {
				replace(typed.Args[0].Pos(), typed.Args[cmdIdx].Pos(), "sh -c ")
				nested(typed.Args[cmdIdx])
				return true
			}
			run, writer := wrappedWriterRun(typed.Args, anyProgram)
			if !writer {
				return true
			}
			text, shell := shellOptionsString(typed.Args, run.Index)
			if shell {
				nested(typed.Args[text])
			} else if body, plain := plainShellString(typed.Args, run.Index); plain {
				nested(typed.Args[body])
			}
			if run.Dir == "" && shell {
				replace(typed.Args[0].Pos(), typed.Args[text].Pos(), wrapperUserBindings(command, typed.Args, text, run.Index)+"sh -c ")
				return true
			}
			if run.Index == 0 {
				return true
			}
			if run.Dir == "" {
				replace(typed.Args[0].Pos(), typed.Args[run.Index].Pos(), wrapperUserBindings(command, typed.Args, run.Index, run.Index))
				return true
			}
			open := typed.Args[0].Pos()
			if len(typed.Assigns) > 0 {
				open = typed.Assigns[0].Pos()
				replace(open, open, "( cd "+wrapperDirWord(run.Dir)+" && ")
				replace(typed.Args[0].Pos(), typed.Args[run.Index].Pos(), wrapperUserBindings(command, typed.Args, run.Index, run.Index))
			} else {
				replace(open, typed.Args[run.Index].Pos(), "( cd "+wrapperDirWord(run.Dir)+" && "+wrapperUserBindings(command, typed.Args, run.Index, run.Index))
			}
			if shell {
				replace(typed.Args[run.Index].Pos(), typed.Args[text].Pos(), "sh -c ")
			}
			replace(typed.End(), typed.End(), " )")
		}
		return true
	})
	return applyASTEdits(command, edits)
}

func unwrapCanonicalRaiseOnlyFile(file *syntax.File, command string) (twin, dir string, ok, unmodeled bool) {
	defer func() {
		if recover() != nil {
			twin, dir, ok, unmodeled = "", "", false, false
		}
	}()
	if len(file.Stmts) != 1 {
		return
	}
	stmt := file.Stmts[0]
	if stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown || stmt.Semicolon.IsValid() || len(stmt.Redirs) != 0 {
		return
	}
	firstStage := stmt
	for binary, pipeline := firstStage.Cmd.(*syntax.BinaryCmd); pipeline; binary, pipeline = firstStage.Cmd.(*syntax.BinaryCmd) {
		if binary.Op != syntax.Pipe || binary.X == nil || binary.X.Negated ||
			binary.X.Background || binary.X.Coprocess || binary.X.Disown || len(binary.X.Redirs) != 0 {
			return
		}
		firstStage = binary.X
	}
	call, simple := firstStage.Cmd.(*syntax.CallExpr)
	if !simple || len(call.Assigns) != 0 || len(call.Args) < 2 {
		return
	}
	values := make([]string, len(call.Args))
	statics := make([]bool, len(call.Args))
	maybeIdentity := false
	for i, arg := range call.Args {
		projection := projectPOSIXWord(arg)
		values[i], statics[i] = projection.Value, !projection.Expands
		maybeIdentity = maybeIdentity || (statics[i] && wrapperProgramName(values[i]) == "runuser")
	}
	if !maybeIdentity {
		return
	}
	word := func(at int) (string, bool) {
		if at >= len(call.Args) {
			return "", false
		}
		return values[at], statics[at]
	}
	child, layers, sawIdentity := 0, 0, false
	var run PrefixWrapperRun
	for {
		program, static := word(child)
		if !static || program == "" {
			unmodeled = layers > 0 || child == 0
			return
		}
		name := wrapperProgramName(program)
		if name != "runuser" && !prefixWrapperPrograms()[name] {
			break
		}
		if layers >= MaxPrefixWrapperChain || !exactWrapperProgramPath(program, name) || exactUnwrapExcluded()[name] {
			unmodeled = true
			return
		}
		if name == "runuser" {
			sawIdentity = true
			flag, flagStatic := word(child + 1)
			user, userStatic := word(child + 2)
			sep, sepStatic := word(child + 3)
			if !flagStatic || !userStatic || !sepStatic {
				unmodeled = true
				return
			}
			if flag != "-u" || user == "" || strings.HasPrefix(user, "-") || sep != "--" {
				next, known := runuserStaticChildIndex(word, child, len(call.Args))
				if !known {
					unmodeled = true
					return
				}
				unmodeled = true
				child = next
			} else {
				child += 4
			}
		} else {
			next, known := wrapperChildIndex(name, word, len(call.Args), child, &run)
			if !known || next <= child || run.DirUnknown || (run.Dir != "" && !strings.HasPrefix(run.Dir, "/")) {
				unmodeled = true
				return
			}
			child = next
		}
		layers++
	}
	if layers == 0 || !sawIdentity {
		return
	}
	program, programStatic := word(child)
	if !programStatic || program == "" || strings.HasPrefix(program, "-") || strings.Contains(program, "=") {
		unmodeled = true
		return
	}
	start, end := int(call.Args[0].Pos().Offset()), int(call.Args[child].Pos().Offset())
	if start < 0 || end <= start || end > len(command) {
		return
	}
	return command[:start] + command[end:], run.Dir, true, unmodeled
}

func unwrapCanonicalBareExecFile(file *syntax.File, command string) (string, bool) {
	if len(command) > 64<<10 || len(file.Stmts) != 1 {
		return "", false
	}
	stmt := file.Stmts[0]
	call, simple := stmt.Cmd.(*syntax.CallExpr)
	if !simple || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown ||
		stmt.Semicolon.IsValid() || len(stmt.Redirs) != 0 || len(call.Assigns) != 0 || len(call.Args) < 2 ||
		call.Args[0].Lit() != "exec" || call.Args[1].Lit() == "" || strings.HasPrefix(call.Args[1].Lit(), "-") {
		return "", false
	}
	start, end := int(call.Args[0].Pos().Offset()), int(call.Args[1].Pos().Offset())
	if start < 0 || end <= start || end > len(command) {
		return "", false
	}
	return command[:start] + command[end:], true
}

func unwrapCanonicalLoginShellFile(file *syntax.File, command string) (string, bool) {
	if len(command) > 64<<10 || len(file.Stmts) != 1 || len(file.Stmts[0].Redirs) != 0 ||
		file.Stmts[0].Negated || file.Stmts[0].Background {
		return "", false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 || len(call.Args) != 3 || call.Args[0].Lit() != "bash" {
		return "", false
	}
	start, end := int(call.Args[1].Pos().Offset()), int(call.Args[1].End().Offset())
	if start < 0 || end > len(command) || command[start:end] != "-lc" {
		return "", false
	}
	body, static := loginShellLiteralBody(call.Args[2])
	if !static {
		return "", false
	}
	inner, parsed := shellparse.Parse(body)
	if !parsed || len(inner.Stmts) != 1 || len(inner.Stmts[0].Redirs) != 0 ||
		inner.Stmts[0].Negated || inner.Stmts[0].Background {
		return "", false
	}
	writer, ok := inner.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(writer.Assigns) != 0 || len(writer.Args) != 2 || writer.Args[0].Lit() != "tee" {
		return "", false
	}
	target := writer.Args[1].Lit()
	if !strings.HasPrefix(target, "/") || !strings.Contains(target, "/../") {
		return "", false
	}
	return command[:start] + "-c" + command[end:], true
}

func loginShellLiteralBody(word *syntax.Word) (string, bool) {
	if word == nil || len(word.Parts) != 1 {
		return "", false
	}
	switch part := word.Parts[0].(type) {
	case *syntax.SglQuoted:
		return part.Value, part.Value != ""
	case *syntax.DblQuoted:
		var body strings.Builder
		for _, child := range part.Parts {
			literal, ok := child.(*syntax.Lit)
			if !ok {
				return "", false
			}
			body.WriteString(literal.Value)
		}
		return body.String(), body.Len() != 0
	}
	return "", false
}

// ============================================================================
// Backwards-Compatible Thin Adapters (for hookpaths & direct unit callers)
// ============================================================================

func WrapperUnwrapTwin(command string) (string, bool) {
	return UnwrapCanonicalWrapperCommand(command).AnyProgramTwin()
}

func WrapperUnwrapWriterTwin(command string) (string, bool) {
	return UnwrapCanonicalWrapperCommand(command).WriterTwin()
}

func WrapperUnwrapExactTwin(command string) (string, bool) {
	twin, ok, _ := UnwrapCanonicalWrapperCommand(command).ExactTwin()
	return twin, ok
}

func WrapperUnwrapRaiseOnlyTwinParts(command string) (string, string, bool, bool) {
	return UnwrapCanonicalWrapperCommand(command).RaiseOnlyTwin()
}

// isSafeEnvSplitDisplayArg reports whether an `env -S` split-string argument is
// a static, option-only invocation of a plain read-only display utility (e.g.
// `env -S 'cat -n'`, GAP-0236), with no variable expansion, assignment, path
// separator, shell metacharacter, or file operand.
func isSafeEnvSplitDisplayArg(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "$`;|&<>") {
		return false
	}
	if _, prot := ProtectedSurfaceReach(trimmed, "", ""); prot {
		return false
	}
	var tokens []string
	var cur strings.Builder
	inTok := false
	inSingle := false
	inDouble := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(trimmed) {
				next := trimmed[i+1]
				if next == '_' {
					cur.WriteByte(' ')
				} else {
					cur.WriteByte(next)
				}
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			if inTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inTok = false
			}
		case '#':
			if !inTok {
				i = len(trimmed)
			} else {
				cur.WriteByte(c)
			}
		case '\'':
			inSingle = true
			inTok = true
		case '"':
			inDouble = true
			inTok = true
		case '\\':
			if i+1 < len(trimmed) {
				next := trimmed[i+1]
				if next == '_' {
					cur.WriteByte(' ')
				} else {
					cur.WriteByte(next)
				}
				i++
				inTok = true
			} else {
				return false
			}
		default:
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inSingle || inDouble {
		return false
	}
	if inTok {
		tokens = append(tokens, cur.String())
	}
	if len(tokens) == 0 {
		return false
	}
	idx := 0
	for idx < len(tokens) {
		tok := tokens[idx]
		if tok == "--" {
			idx++
			break
		}
		if tok == "-u" || tok == "--unset" {
			if idx+1 >= len(tokens) {
				return false
			}
			role := ClassifyEnvVarRole(tokens[idx+1])
			if role.IsExecutionSensitive() || role == EnvRolePath || role == EnvRoleHomeCWD {
				return false
			}
			idx += 2
			continue
		}
		if strings.HasPrefix(tok, "--unset=") {
			role := ClassifyEnvVarRole(strings.TrimPrefix(tok, "--unset="))
			if role.IsExecutionSensitive() || role == EnvRolePath || role == EnvRoleHomeCWD {
				return false
			}
			idx++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			return false
		}
		if name, _, hasEq := strings.Cut(tok, "="); hasEq && name != "" && !strings.ContainsAny(name, "/\\") {
			role := ClassifyEnvVarRole(name)
			if role.IsExecutionSensitive() || role == EnvRolePath || role == EnvRoleHomeCWD {
				return false
			}
			idx++
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return false
	}
	prog := strings.ToLower(tokens[idx])
	if strings.ContainsAny(prog, "/\\") {
		return false
	}
	switch prog {
	case "cat", "head", "tail", "wc", "nl", "less", "more", "sort", "uniq", "tr", "cut", "column", "ls":
		for _, f := range tokens[idx+1:] {
			if !strings.HasPrefix(f, "-") || f == "-" || f == "--" {
				return false
			}
		}
		return true
	case "claude", "codex":
		for _, f := range tokens[idx+1:] {
			if _, prot := ProtectedSurfaceReach(f, "", ""); prot {
				return false
			}
			low := strings.ToLower(f)
			if strings.Contains(low, "disableallhooks") || strings.Contains(low, "hooks") || strings.Contains(low, "setting-sources") {
				return false
			}
		}
		return true
	default:
		return false
	}
}
