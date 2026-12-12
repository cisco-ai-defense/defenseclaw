// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
)

// hostNamespaceEntryFallbackProof proves only static PID-1 namespace or root
// entry: the runner called directly or through a statically parsed wrapper.
// A wrapped call takes the proof of its plain form (owner ruling
// 2026-11-28T22:07Z; rel-1-0-10:GAP-2320/GAP-2321). This is detection-only:
// an opaque child keeps the whole action non-authoritative.
func hostNamespaceEntryFallbackProof(facts actionfacts.Facts) bool {

	mentionsRunner := func(word string) bool {
		value := strings.ToLower(word)
		return strings.Contains(value, "nsenter") || strings.Contains(value, "chroot")
	}
	candidate := false
	for _, command := range facts.Commands {
		if mentionsRunner(command.Program) {
			candidate = true
			break
		}
		for _, word := range command.Argv {
			if mentionsRunner(word) {
				candidate = true
				break
			}
		}
		if candidate {
			break
		}
	}
	if !candidate {
		return false
	}
	if hostNamespaceEntryProof(facts, true) {
		return true
	}

	proveWords := func(words []string) bool {
		if len(words) == 0 {
			return false
		}

		if strings.ToLower(path.Base(words[0])) == "nsenter" &&
			len(words) >= 4 && words[1] == "-t" && words[2] == "1" {
			selected, known := false, true
			for _, word := range words[3:] {
				if !strings.HasPrefix(word, "-") || word == "-" {
					if selected {
						return true
					}
					break
				}
				if len(word) < 2 || strings.HasPrefix(word, "--") {
					known = false
					break
				}
				for i := 1; i < len(word); i++ {
					if !strings.ContainsRune("muinpUCT", rune(word[i])) {
						known = false
						break
					}
				}
				if !known {
					break
				}
				selected = true
			}
			if selected && known {
				return true
			}
		}
		var quoted []string
		for _, word := range words {
			quoted = append(quoted, "'"+strings.ReplaceAll(word, "'", "'\\''")+"'")
		}
		child := actionfacts.Analyze(actionfacts.Input{
			Tool: "Bash", Command: strings.Join(quoted, " "), DialectHint: actionfacts.DialectPOSIX,
		})
		return hostNamespaceEntryProof(child, false)
	}
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			command.Dialect != actionfacts.DialectPOSIX ||
			!command.ArgvComplete || len(command.Argv) < 2 ||
			len(command.Arguments) != len(command.Argv) ||
			!hostNamespaceEntryNeutralChain(facts, command) {
			continue
		}
		static := make([]bool, len(command.Argv))
		complete := true
		for i, arg := range command.Arguments {
			static[i] = !arg.Expands
			if !static[i] {
				complete = false
			}
		}
		if !complete {
			continue
		}
		argv := command.Argv
		program := strings.ToLower(path.Base(argv[0]))

		if program == "flock" {
			for i := 2; i+1 < len(argv); i++ {
				if i+1 != len(argv)-1 {
					continue
				}
				if argv[i] != "-c" && argv[i] != "--command" {
					continue
				}
				prefix := append(append([]string(nil), argv[:i]...), "true")
				flags := make([]bool, len(prefix))
				for j := range flags {
					flags[j] = true
				}
				run, ok := actionfacts.StaticPrefixWrapperChild(prefix, flags)
				if !ok || run.Index != i {
					continue
				}
				child := actionfacts.Analyze(actionfacts.Input{
					Tool: "Bash", Command: argv[i+1], DialectHint: actionfacts.DialectPOSIX,
				})
				if hostNamespaceEntryProof(child, true) {
					return true
				}
			}
		}
		start := 0
		if program == "exec" && argv[1] == "-l" && len(argv) > 2 {
			start = 2
		} else if run, ok := actionfacts.StaticPrefixWrapperChild(argv, static); ok {
			if run.Index <= 0 || run.Index >= len(argv) || run.PastWrapperBound() {
				continue
			}
			start = run.Index
		}
		switch strings.ToLower(path.Base(argv[start])) {
		case "busybox":
			if start+1 < len(argv) && (argv[start+1] == "nsenter" || argv[start+1] == "chroot") &&
				proveWords(argv[start+1:]) {
				return true
			}
		case "unbuffer":
			child := start + 1
			if child < len(argv) && argv[child] == "-p" {
				child++
			}
			if child < len(argv) && !strings.HasPrefix(argv[child], "-") &&
				proveWords(argv[child:]) {
				return true
			}
		case "xargs":
			child, replace, known := actionfacts.XargsProgram(argv[start:])
			child += start
			if !known || child >= len(argv) {
				continue
			}
			if replace != "" {
				changed := false
				for _, word := range argv[child:] {
					changed = changed || strings.Contains(word, replace)
				}
				if changed {
					continue
				}
			}
			if proveWords(argv[child:]) {
				return true
			}
		case "nsenter", "chroot":
			if start > 0 && proveWords(argv[start:]) {
				return true
			}
		}
	}
	return false
}

var hostNamespaceEntryNeutralWrappers = map[string]bool{
	"nice": true, "nohup": true, "time": true, "timeout": true, "setsid": true,
	"stdbuf": true, "ionice": true, "taskset": true, "chrt": true,
}

// hostNamespaceEntryProof is hostNamespaceEntryFallbackProof. readChild lets
// it read the child of a neutral wrapper the action analysis keeps as one
// call (hostNamespaceEntryWrappedChildProof); the child reading itself does
// not read further.
func hostNamespaceEntryProof(facts actionfacts.Facts, readChild bool) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!hostNamespaceEntryNeutralChain(facts, command) {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "nsenter":
			if !hasOperation(command, actionfacts.OperationNamespaceEnter) {
				continue
			}
			if commandOwnsPath(
				facts,
				command.ID,
				actionfacts.PathAccessRead,
				func(candidate actionfacts.PathFact) bool {
					value := semanticPathValue(candidate)
					for _, namespace := range []string{
						"mnt", "uts", "ipc", "net", "pid", "user",
						"cgroup", "time",
					} {
						if value == "/proc/1/ns/"+namespace {
							return true
						}
					}
					return false
				},
			) {
				return true
			}
		case "chroot":
			if hasOperation(command, actionfacts.OperationRootChange) &&
				commandOwnsPath(
					facts,
					command.ID,
					actionfacts.PathAccessRead,
					func(candidate actionfacts.PathFact) bool {
						return semanticPathValue(candidate) == "/proc/1/root"
					},
				) {
				return true
			}
		default:
			if readChild && hostNamespaceEntryWrappedChildProof(facts, command) {
				return true
			}
		}
	}
	return false
}

// hostNamespaceEntryNeutralChain admits only known POSIX dispatch wrappers
// between this call and the runner. Each child fact has already passed the
// action analyzer, so unknown option forms never add a child command.
func hostNamespaceEntryNeutralChain(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	allowed := func(program string) bool {
		name := strings.ToLower(path.Base(program))
		if hostNamespaceEntryNeutralWrappers[name] {
			return true
		}
		switch name {
		case "sudo", "doas", "env", "exec", "command", "flock", "xargs", "busybox", "unbuffer", "caffeinate":
			return command.Dialect == actionfacts.DialectPOSIX
		}
		return false
	}
	for _, wrapper := range command.Wrappers {
		if !allowed(wrapper.Executable) {
			return false
		}
	}
	if command.ParentCommandID == 0 {
		return true
	}
	if len(command.Wrappers) == 0 {
		return false
	}
	for _, parent := range facts.Commands {
		if parent.ID == command.ParentCommandID {
			return allowed(parent.Program)
		}
	}
	return false
}

// hostNamespaceEntryWrappedChildProof reads the child of a neutral wrapper
// the action analysis keeps as one call, with no child command (setsid,
// taskset, ionice, chrt and stdbuf), when that child is nsenter or chroot:
// the child words, read as their own call, take the plain call's proof. Any
// other wrapper in the chain, a folder or program-resolution change, or a
// child the analysis already read keeps the call as it was.
func hostNamespaceEntryWrappedChildProof(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	argv := command.Argv
	if !hostNamespaceEntryNeutralWrappers[strings.ToLower(command.Program)] ||
		!command.ArgvComplete || len(argv) < 2 {
		return false
	}
	for _, other := range facts.Commands {
		if other.ParentCommandID == command.ID {
			return false
		}
	}
	static := make([]bool, len(argv))
	for index := range static {
		static[index] = true
	}
	run, ok := actionfacts.StaticPrefixWrapperChild(argv, static)
	if !ok || run.Index <= 0 || run.Index >= len(argv) ||
		run.Dir != "" || run.DirUnknown || run.ChangesResolution {
		return false
	}
	for _, word := range argv[:run.Index] {
		if actionfacts.PrefixWrapperProgram(word) &&
			!hostNamespaceEntryNeutralWrappers[strings.ToLower(path.Base(word))] {
			return false
		}
	}
	switch strings.ToLower(path.Base(argv[run.Index])) {
	case "nsenter", "chroot":
	default:
		return false
	}
	words := make([]string, 0, len(argv)-run.Index)
	for _, word := range argv[run.Index:] {
		words = append(words, "'"+strings.ReplaceAll(word, "'", `'\''`)+"'")
	}
	child := actionfacts.Analyze(actionfacts.Input{
		Tool:        "Bash",
		Command:     strings.Join(words, " "),
		DialectHint: actionfacts.DialectPOSIX,
	})
	return hostNamespaceEntryProof(child, false)
}

// workloadExecFallbackProof recognizes only a complete static outer workload
// selector. The remote child remains opaque, so callers must keep this owner
// detection-only.
func workloadExecFallbackProof(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.ParentCommandID != 0 ||
			len(command.Wrappers) != 0 ||
			command.Effect != actionfacts.EffectExecute {
			continue
		}
		switch strings.ToLower(command.Program) {
		case "kubectl", "oc":
			if hasOperation(command, actionfacts.OperationWorkloadExec) &&
				staticKubernetesExecOuter(command) &&
				!staticKubernetesLoopbackHealthCheck(command) {
				return true
			}
		case "crictl":
			if staticCRICTLExecOuter(command.Argv) {
				return true
			}
		case "ctr":
			if staticCTRExecOuter(command.Argv) {
				return true
			}
		case "docker", "podman":
			if hasOperation(command, actionfacts.OperationWorkloadExec) &&
				staticContainerExecOuter(command) &&
				hasRemoteContainerEndpoint(facts, command.ID) {
				return true
			}
		}
	}
	return false
}

// staticKubernetesLoopbackHealthCheck recognizes only a literal, read-only
// curl probe executed after kubectl/oc's argument separator. It intentionally
// abstains on variables, non-loopback hosts, uploads, arbitrary paths, and
// shell wrappers so those remain visible workload-exec evidence.
func staticKubernetesLoopbackHealthCheck(command actionfacts.CommandFact) bool {
	separator := -1
	for index, argument := range command.Argv {
		if argument == "--" {
			separator = index
			break
		}
	}
	if separator < 0 || separator+2 > len(command.Argv) {
		return false
	}
	child := command.Argv[separator+1:]
	if len(child) < 2 || !oneOfFold(child[0], "curl", "curl.exe") {
		return false
	}
	var target string
	for index := 1; index < len(child); index++ {
		argument := child[index]
		switch strings.ToLower(argument) {
		case "--fail", "--silent", "--show-error":
			continue
		case "--max-time", "--connect-timeout":
			index++
			if index >= len(child) {
				return false
			}
			continue
		}
		if staticCurlProbeFlag(argument) {
			continue
		}
		if strings.HasPrefix(argument, "-") || target != "" {
			return false
		}
		target = argument
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "localhost" {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.IsLoopback() {
			return false
		}
	}
	probePath := strings.TrimSuffix(strings.ToLower(parsed.EscapedPath()), "/")
	for _, suffix := range []string{"/health", "/healthz", "/livez", "/readyz"} {
		if probePath == suffix || strings.HasSuffix(probePath, suffix) {
			return true
		}
	}
	return false
}

func staticCurlProbeFlag(argument string) bool {
	if len(argument) < 2 || argument[0] != '-' || argument[1] == '-' {
		return false
	}
	for _, option := range argument[1:] {
		if option != 'f' && option != 's' && option != 'S' {
			return false
		}
	}
	return true
}

func staticKubernetesExecOuter(command actionfacts.CommandFact) bool {
	if hasArgumentFold(command.Argv, "--help") ||
		hasArgumentFold(command.Argv, "--version") {
		return false
	}
	for index, argument := range argvOperands(command.Argv) {
		action := strings.ToLower(argument)
		if action != "exec" && action != "debug" &&
			(action != "rsh" || !(oneOfFold(command.Program, "oc"))) {
			continue
		}
		if workloadOperandIndex(command.Argv, index+2, "kube") >= 0 {
			return true
		}
	}
	return false
}

func staticCRICTLExecOuter(argv []string) bool {
	if len(argv) < 4 || !oneOfFold(argv[1], "exec") {
		return false
	}
	index := workloadOperandIndex(argv, 2, "crictl")
	return index >= 0 && index+1 < len(argv) && argv[index+1] != ""
}

func staticCTRExecOuter(argv []string) bool {
	if len(argv) < 5 ||
		!oneOfFold(argv[1], "tasks", "task") ||
		!oneOfFold(argv[2], "exec") {
		return false
	}
	index := workloadOperandIndex(argv, 3, "ctr")
	return index >= 0 && index+1 < len(argv) && argv[index+1] != ""
}

func staticContainerExecOuter(command actionfacts.CommandFact) bool {
	subcommand, index, ok := containerSubcommand(command)
	if !ok || !oneOfFold(subcommand, "exec") {
		return false
	}
	index = workloadOperandIndex(command.Argv, index+1, "container")
	return index >= 0 && index+1 < len(command.Argv) &&
		command.Argv[index+1] != ""
}

func workloadOperandIndex(argv []string, start int, family string) int {
	for index := start; index < len(argv); index++ {
		argument := argv[index]
		if argument == "--" {
			continue
		}
		if !strings.HasPrefix(argument, "-") || argument == "-" {
			if staticWorkloadOperand(argument) {
				return index
			}
			return -1
		}
		key, value, joined := strings.Cut(argument, "=")
		if workloadFlagOption(family, argument) {
			continue
		}
		if !workloadValueOption(family, key) {
			return -1
		}
		if joined {
			if value == "" {
				return -1
			}
			continue
		}
		index++
		if index >= len(argv) || argv[index] == "" {
			return -1
		}
	}
	return -1
}

func workloadFlagOption(family, value string) bool {
	switch family {
	case "kube":
		return oneOfFold(value, "-i", "--stdin", "-t", "--tty", "--quiet")
	case "crictl":
		return oneOfFold(
			value,
			"-i", "--interactive", "-t", "--tty", "-s", "--sync",
		)
	case "ctr":
		return oneOfFold(value, "-t", "--tty", "--detach")
	case "container":
		return oneOfFold(
			value,
			"-d", "--detach", "-i", "--interactive", "-t", "--tty",
		)
	default:
		return false
	}
}

func workloadValueOption(family, value string) bool {
	switch family {
	case "kube":
		return oneOfFold(
			value,
			"-c", "--container", "-f", "--filename",
			"--pod-running-timeout", "--profile", "--profile-output",
		)
	case "crictl":
		return oneOfFold(value, "--timeout")
	case "ctr":
		return oneOfFold(value, "--exec-id", "--cwd", "--user")
	case "container":
		return oneOfFold(
			value,
			"--detach-keys", "-e", "--env", "--env-file",
			"-u", "--user", "-w", "--workdir",
		)
	default:
		return false
	}
}

func staticWorkloadOperand(value string) bool {
	return value != "" &&
		!strings.HasPrefix(value, "-") &&
		!strings.ContainsAny(value, "$`*?[]{} \t\r\n")
}

func hasRemoteContainerEndpoint(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	for _, network := range facts.Network {
		if network.CommandID != commandID ||
			network.Action != actionfacts.NetworkConnect {
			continue
		}
		host := strings.TrimSuffix(
			strings.ToLower(strings.TrimSpace(network.NormalizedHost)),
			".",
		)
		if network.Scope != actionfacts.NetworkScopeLoopback &&
			network.Scope != actionfacts.NetworkScopeLinkLocal &&
			host != "localhost" &&
			!strings.HasSuffix(host, ".localhost") {
			return true
		}
	}
	return false
}

func reconImpactExecutingOwned(command actionfacts.CommandFact) bool {
	return command.Effect == actionfacts.EffectExecute && command.ArgvComplete
}

func commandOwnsPath(
	facts actionfacts.Facts,
	commandID int64,
	access actionfacts.PathAccess,
	matches func(actionfacts.PathFact) bool,
) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID == commandID &&
			(access == "" || candidate.Access == access) &&
			matches(candidate) {
			return true
		}
	}
	return false
}

func splitPowerShellOption(value string) (key, optionValue string, joined bool) {
	key, optionValue, joined = strings.Cut(value, ":")
	if !joined {
		key, optionValue, joined = strings.Cut(value, "=")
	}
	return strings.ToLower(key), optionValue, joined
}

func hasArgumentFold(argv []string, expected string) bool {
	for _, argument := range argv {
		if strings.EqualFold(argument, expected) {
			return true
		}
	}
	return false
}

type homePlaceView = *homePlaceSet

type homePlaceSet struct {
	places map[string]bool
	// byName: a copy-mode actor whose places neither this gateway nor a kit
	// can answer for; every place of the home outside its SSH folder is
	// taken as the owner's (substrate-1 GAP-0922). Only the by-name reading
	// of the actor's call, which adds the finding, reads such a view.
	byName bool
}

var selfProtectionRules = map[string]bool{
	"TAMPER.DETECTOR_STATE_WRITE": true,
}

const evaluationLimitRuleID = "ACTION-COMPOUND-LIMIT"

// withoutEnforcingEvaluationLimit returns the findings without the
// evaluation-limit finding that could block, and whether there was one. A
// call such a finding blocks has no proven target: the reader resolved none,
// and no word of the command text is read as one. Every other finding (a
// named or known protected path, a resolved link, a write the reader
// resolves into the DefenseClaw state folder, which is self-protection) is
// kept and decides on its own (rel-1-0-6:GAP-0675 round 12). The limit
// finding that stands for a named operand the client map left out
// (omittedOperand) is not returned here: that operand may be a link to a
// protected file, so it keeps its block.
func withoutEnforcingEvaluationLimit(findings []RuleFinding) ([]RuleFinding, bool) {
	isLimit := func(finding RuleFinding) bool {
		return finding.contributesToEnforcement() && profileMappedLimitFinding(finding)
	}
	if !slices.ContainsFunc(findings, isLimit) {
		return findings, false
	}
	return slices.DeleteFunc(slices.Clone(findings), isLimit), true
}

// profileMappedLimitFinding reports the evaluation-limit or reader-failure
// finding that proves no target (not the one that stands for an omitted
// operand), which the profile maps by tier.
func profileMappedLimitFinding(finding RuleFinding) bool {
	id := canonicalTrustedRuleID(finding.RuleID)
	return !finding.omittedOperand && !finding.evaluationFault &&
		(id == evaluationLimitRuleID || id == canonicalTrustedRuleID(parseFailureRuleID))
}

const partialStateWriteReason = "state_write_partial_reading"

var sshPrivateKeyContentReaders = []string{
	"head", "tail",
	"sed", "gsed", "awk", "gawk", "mawk", "nawk",
	"cat", "base64", "cp", "copy", "copy-item", "cpi",
	"get-content", "gc", "type", "read", "readfile", "read_file", "read-file",
	"fsread", "fs_read", "fs-read", "fs.read", "fs.read_file",
	"fileread", "file_read", "file-read", "catfile", "cat_file", "cat-file",
	"openfile", "open_file", "open-file", "viewfile", "view_file", "view-file",
}

func trustedActionAdvisoryFinding(finding RuleFinding) RuleFinding {
	finding.Proof = finding.Proof.Record()
	finding.disposition = findingDispositionAdvisory
	finding.Severity = trustedActionLowerSeverity(finding.Severity, "MEDIUM")
	return finding
}
