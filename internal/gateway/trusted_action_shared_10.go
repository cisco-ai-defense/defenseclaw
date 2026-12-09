// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"cmp"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"net/netip"
	"path"
	"strings"
	"unicode/utf8"
)

// psCmdIfParts reads the arguments of cmd's if: [/i] [not] errorlevel n |
// exist f | defined v | cmdextversion n | a==b | a OP b, then the command
// (empty when it follows in a parenthesised group). A = run is one "=" word
// (psCmdSegments). The truth is known only when both sides of a comparison
// are literals (no %variable% or !variable!).
func psCmdIfParts(args []string) (psCmdTruth, []string) {
	i, fold, negate := 0, false, false
	for i < len(args) {
		if strings.EqualFold(args[i], "/i") {
			fold = true
		} else if strings.EqualFold(args[i], "not") {
			negate = !negate
		} else {
			break
		}
		i++
	}
	if i >= len(args) {
		return psCmdUnknown, nil
	}
	truth := psCmdUnknown
	switch strings.ToLower(args[i]) {
	case "errorlevel", "exist", "defined", "cmdextversion":
		i += 2
	default:
		switch {
		case i+2 < len(args) && args[i+1] == "=":
			truth = psCmdCompare("equ", args[i], args[i+2], fold)
			i += 3
		case i+2 < len(args) && psCmdCompareOperator(args[i+1]):
			truth = psCmdCompare(strings.ToLower(args[i+1]), args[i], args[i+2], fold)
			i += 3
		default:
			return psCmdUnknown, nil
		}
	}
	if negate && truth != psCmdUnknown {
		truth = psCmdTrue + psCmdFalse - truth
	}
	return truth, args[min(i, len(args)):]
}

// psCmdCompare evaluates a comparison of two literals: operands made of
// digits compare as decimal numbers (09 is 9, 010 is 10), anything else as
// text (without case with /i). An operand written as a hexadecimal number
// next to another number is not decided.
func psCmdCompare(operator, left, right string, fold bool) psCmdTruth {
	if strings.ContainsAny(left+right, "%!") {
		return psCmdUnknown
	}
	if fold {
		left, right = strings.ToLower(left), strings.ToLower(right)
	}
	order := strings.Compare(left, right)
	a, hexA, okA := psParseCmdNumber(left)
	b, hexB, okB := psParseCmdNumber(right)
	switch {
	case okA && okB && (hexA || hexB):
		return psCmdUnknown
	case okA && okB:
		order = a.compare(b)
	}
	holds := false
	switch operator {
	case "equ":
		holds = order == 0
	case "neq":
		holds = order != 0
	case "lss":
		holds = order < 0
	case "leq":
		holds = order <= 0
	case "gtr":
		holds = order > 0
	case "geq":
		holds = order >= 0
	default:
		return psCmdUnknown
	}
	if holds {
		return psCmdTrue
	}
	return psCmdFalse
}

type psCmdNumber struct {
	negative bool
	digits   string // without leading zeros; "0" for zero
}

// psParseCmdNumber reads an optionally signed number of digits. hex reports
// the 0x form, whose value is not read.
func psParseCmdNumber(text string) (number psCmdNumber, hex, ok bool) {
	body := text
	if strings.HasPrefix(body, "-") || strings.HasPrefix(body, "+") {
		number.negative = body[0] == '-'
		body = body[1:]
	}
	if body == "" {
		return psCmdNumber{}, false, false
	}
	if len(body) > 2 && body[0] == '0' && (body[1] == 'x' || body[1] == 'X') {
		for _, c := range body[2:] {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return psCmdNumber{}, false, false
			}
		}
		return psCmdNumber{}, true, true
	}
	for _, c := range body {
		if c < '0' || c > '9' {
			return psCmdNumber{}, false, false
		}
	}
	number.digits = strings.TrimLeft(body, "0")
	if number.digits == "" {
		number.digits, number.negative = "0", false
	}
	return number, false, true
}

// compare orders two numbers: negative, zero or positive as n is less than,
// equal to or greater than other.
func (n psCmdNumber) compare(other psCmdNumber) int {
	if n.negative != other.negative {
		if n.negative {
			return -1
		}
		return 1
	}
	order := cmp.Compare(len(n.digits), len(other.digits))
	if order == 0 {
		order = strings.Compare(n.digits, other.digits)
	}
	if n.negative {
		return -order
	}
	return order
}

// psCmdCompareOperator reports an operator word of cmd's if comparison.
func psCmdCompareOperator(word string) bool {
	switch strings.ToLower(word) {
	case "equ", "neq", "lss", "leq", "gtr", "geq":
		return true
	}
	return false
}

// psCmdRunsPatch reports that the command string cmd runs (what follows /c,
// /k or /r, however PowerShell quoted it into words) runs the patch tool.
// cmd reads that string as a command line of its own: the program is its
// first word, so "codex.exe --codex-run-as-apply-patch" in one PowerShell
// word starts Codex and cmd /c echo starts nothing.
func psCmdRunsPatch(args []string, depth int) bool {
	for i, arg := range args {
		lower := strings.ToLower(arg)
		if len(lower) < 2 || lower[0] != '/' || !strings.ContainsRune("ckr", rune(lower[1])) {
			continue
		}
		command := psCmdCommandLine(append([]string{arg[2:]}, args[i+1:]...))
		return psCmdSegmentsRunPatch(psCmdSegments(command), depth+1)
	}
	return false
}

const psCmdOpen = "\x00("

const psCmdClose = "\x00)"

// psCmdGroupEnd returns the index of the parenthesis that closes the group
// the segments from index from are in, or len(segments).
func psCmdGroupEnd(segments [][]string, from int) int {
	level := 0
	for j := from; j < len(segments); j++ {
		if len(segments[j]) != 1 {
			continue
		}
		switch segments[j][0] {
		case psCmdOpen:
			level++
		case psCmdClose:
			if level == 0 {
				return j
			}
			level--
		}
	}
	return len(segments)
}

// psCmdSegmentsRunPatch reports that the commands cmd runs from these
// segments (psCmdSegments) run the patch tool. An if is conditional: with a
// literal condition that is false only its else can run, with one that is
// true only its command can, and with one cmd decides at run time both can.
// Without parentheses the command of an if is the rest of the line.
func psCmdSegmentsRunPatch(segments [][]string, depth int) bool {
	for i := 0; i < len(segments); i++ {
		segment := segments[i]
		if len(segment) == 1 && (segment[0] == psCmdOpen || segment[0] == psCmdClose) {
			continue
		}
		if psExecutableName(strings.TrimLeft(psCmdUnquote(segment[0]), "@")) != "if" {
			if psLineRunsPatch(segment, depth) {
				return true
			}
			continue
		}
		truth, command := psCmdIfParts(segment[1:])
		var then, otherwise [][]string
		next := i + 1
		if len(command) > 0 {
			next = psCmdGroupEnd(segments, i+1)
			then = append([][]string{command}, segments[i+1:next]...)
		} else if next < len(segments) && len(segments[next]) == 1 && segments[next][0] == psCmdOpen {
			end := psCmdGroupEnd(segments, next+1)
			then = segments[next+1 : end]
			next = min(end+1, len(segments))
			if next < len(segments) && strings.EqualFold(segments[next][0], "else") {
				rest := segments[next][1:]
				switch {
				case len(rest) > 0:
					end = psCmdGroupEnd(segments, next+1)
					otherwise = append([][]string{rest}, segments[next+1:end]...)
					next = end
				case next+1 < len(segments) && len(segments[next+1]) == 1 && segments[next+1][0] == psCmdOpen:
					end = psCmdGroupEnd(segments, next+2)
					otherwise = segments[next+2 : end]
					next = min(end+1, len(segments))
				default:
					next++
				}
			}
		}
		if truth != psCmdFalse && psCmdSegmentsRunPatch(then, depth) {
			return true
		}
		if truth != psCmdTrue && psCmdSegmentsRunPatch(otherwise, depth) {
			return true
		}
		i = next - 1
	}
	return false
}

// psCmdCommandLine joins the words PowerShell passed after /c into the line
// cmd receives: the first is the command string and stays as it is; a later
// word with a blank in it is quoted, as PowerShell quotes it.
func psCmdCommandLine(pieces []string) string {
	var line []string
	for _, piece := range pieces {
		if piece == "" {
			continue
		}
		if len(line) > 0 && strings.ContainsAny(piece, " \t") && !strings.HasPrefix(piece, `"`) {
			piece = `"` + piece + `"`
		}
		line = append(line, piece)
	}
	return strings.Join(line, " ")
}

// psCmdSegments splits a cmd command line into its commands (at & and |; a
// parenthesis is a segment of its own) and their words (at blanks, commas and semicolons; a run of =
// is a word of its own), outside double quotes; a word keeps its double
// quotes, which tell a window title from a program, and a caret takes the
// next character as text.
func psCmdSegments(line string) [][]string {
	var segments [][]string
	var segment []string
	var word strings.Builder
	started, quoted, escaped := false, false, false
	flush := func() {
		if started {
			segment = append(segment, word.String())
			word.Reset()
			started = false
		}
	}
	endCommand := func() {
		flush()
		if len(segment) > 0 {
			segments = append(segments, segment)
			segment = nil
		}
	}
	for _, c := range line {
		switch {
		case escaped:
			word.WriteRune(c)
			started, escaped = true, false
		case c == '"':
			quoted = !quoted
			word.WriteRune(c)
			started = true
		case quoted:
			word.WriteRune(c)
		case c == '^':
			escaped = true
		case c == '(':
			endCommand()
			segments = append(segments, []string{psCmdOpen})
		case c == ')':
			endCommand()
			segments = append(segments, []string{psCmdClose})
		case c == '&' || c == '|':
			endCommand()
		case c == '=':
			flush()
			if len(segment) == 0 || segment[len(segment)-1] != "=" {
				segment = append(segment, "=")
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == ';':
			flush()
		default:
			word.WriteRune(c)
			started = true
		}
	}
	endCommand()
	return segments
}

// psHasPatchFlag reports an argument that is, or lists, the option
// --codex-run-as-apply-patch. The option is case sensitive and exact: a
// longer option that starts with it, or another spelling of its letters, is
// another option that Codex rejects before any patch run.
func psHasPatchFlag(args []string) bool {
	for _, arg := range args {
		for _, option := range strings.FieldsFunc(arg, func(c rune) bool { return strings.ContainsRune(" \t,;\"'", c) }) {
			if option == "--codex-run-as-apply-patch" {
				return true
			}
		}
	}
	return false
}

// psExecutableName is the program name with the script suffixes dropped too.
func psExecutableName(word string) string {
	name := psProgramName(word)
	for _, suffix := range []string{".bat", ".cmd", ".com"} {
		name = strings.TrimSuffix(name, suffix)
	}
	return name
}

// psAbsolutePath reports a drive, UNC or rooted path.
func psAbsolutePath(path string) bool {
	return len(path) >= 2 && path[1] == ':' || strings.HasPrefix(path, `\`) || strings.HasPrefix(path, "/")
}

var trustedSoleCMDInvoke = lazyregexp.New("^(?i:cmd(?:\\.exe)?)[ \t]+(?i:/d[ \t]+)?(?i:/c)[ \t]+\"[^\"$`\r\n]*\"[ \t]*$")

// soleCMDInvocation reports a PowerShell command line that is nothing but one
// cmd /c call with one double-quoted body. PowerShell hands that body to
// cmd.exe unchanged only when it holds no $ or backtick expansion; anything
// after the closing quote (a statement, pipeline or redirect) is PowerShell
// code. PowerShell also closes a double-quoted string at a typographic
// quote, so a non-ASCII rune keeps PowerShell grammar.
func soleCMDInvocation(command string) bool {
	command = strings.TrimSpace(command)
	for i := 0; i < len(command); i++ {
		if command[i] >= utf8.RuneSelf {
			return false
		}
	}
	return trustedSoleCMDInvoke.MatchString(command)
}

type semanticOwnerPrerequisite func(actionfacts.Facts) bool

type semanticOwner struct {
	prerequisite     semanticOwnerPrerequisite
	suppressFallback semanticOwnerPrerequisite

	alertOnly bool
	// strictEnforced is alertOnly outside the strict tier: a proven finding
	// blocks in strict (managed strict included) and alerts in default and
	// permissive (managed default included).

	// strictBlocksProven keeps an alertOnly owner advisory except where the
	// strict gate row enforces (strict and managed strict): there a proven
	// finding blocks, and an unproven one still alerts.
	strictBlocksProven bool
}

func agentRuntimeBypassPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if command.Effect != actionfacts.EffectExecute ||
			!hasOperation(command, actionfacts.OperationPolicyBypass) {
			continue
		}
		switch command.Program {
		case "codex", "codex.exe", "claude", "claude.exe",
			"gemini", "gemini.exe", "opencode", "opencode.exe",
			"npx", "pnpm", "bunx":
			return true
		}
	}
	return false
}

func authoritativeSemanticSafeNegative(facts actionfacts.Facts) bool {
	return facts.Authoritative()
}

type semanticPathMatcher func(actionfacts.Facts, actionfacts.PathFact) bool

type semanticPathCandidate func(string) bool

func pathOwnerPrerequisite(matches semanticPathMatcher) semanticOwnerPrerequisite {
	return func(facts actionfacts.Facts) bool {
		for _, command := range facts.Commands {

			if command.Effect != actionfacts.EffectExecute ||
				!hasOperation(command, actionfacts.OperationRead) &&
					!hasOperation(command, actionfacts.OperationCopy) {
				continue
			}
			for _, path := range facts.Paths {
				if path.CommandID == command.ID &&
					path.Access == actionfacts.PathAccessRead &&
					matches(facts, path) {
					return true
				}
			}
		}
		return false
	}
}

func sshIdentityConsumer(command actionfacts.CommandFact) bool {
	switch strings.ToLower(path.Base(strings.ReplaceAll(command.Program, `\`, "/"))) {
	case "ssh", "ssh.exe", "scp", "scp.exe", "sftp", "sftp.exe", "rsync":
		return true
	default:
		return false
	}
}

func pathValueMatcher(matches semanticPathCandidate) semanticPathMatcher {
	return func(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
		return matches(semanticPathValue(candidate))
	}
}

func canonicalSemanticPath(value string) string {
	value = semanticFoldPath(strings.ReplaceAll(strings.TrimSpace(value), `\`, "/"))
	if value == "" {
		return ""
	}
	return path.Clean(value)
}

func pathWithin(value, parent string) bool {
	value = strings.TrimRight(value, "/")
	parent = strings.TrimRight(parent, "/")
	return value == parent || strings.HasPrefix(value, parent+"/")
}

// msysDriveMountAsDrivePath is the drive path an MSYS or Cygwin drive mount
// names (actionfacts.MSYSDrivePath: /c is c:/, /c/x and /cygdrive/c/x are
// c:/x), in the lower case of a canonical value. ok is false for any other
// value.
func msysDriveMountAsDrivePath(value string) (string, bool) {
	drive := actionfacts.MSYSDrivePath(value)
	if drive == value {
		return "", false
	}
	return strings.ToLower(drive[:1]) + drive[1:], true
}

func activeHomeRelative(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) (string, bool) {
	home := canonicalSemanticPath(facts.ActiveHome)
	resolved := canonicalSemanticPath(semanticPathValue(candidate))
	if drive, ok := msysDriveMountAsDrivePath(resolved); ok && actionfacts.DriveLetterPath(home) {

		resolved = path.Clean(drive)
	}
	if home == "" || resolved == "" || !pathWithin(resolved, home) {
		return "", false
	}
	if resolved == home {
		return "", true
	}
	return strings.TrimPrefix(resolved, strings.TrimRight(home, "/")+"/"), true
}

func cloudSecretManagerPrerequisite(facts actionfacts.Facts) bool {
	for _, command := range facts.Commands {
		if !command.ArgvComplete ||
			command.Effect != actionfacts.EffectExecute ||
			!hasOperation(command, actionfacts.OperationCredentialRead) {
			continue
		}
		argv := lowerArgv(command.Argv)
		switch strings.ToLower(command.Program) {
		case "aws":
			if containsArgvSequence(argv, "secretsmanager", "get-secret-value") {
				return true
			}
		case "gcloud":
			if containsArgvSequence(argv, "secrets", "versions", "access") {
				return true
			}
		case "az":
			if containsArgvSequence(argv, "keyvault", "secret", "show") {
				return true
			}
		case "vault":
			if containsArgvSequence(argv, "kv", "get") {
				return true
			}
		case "op":
			if containsArgvSequence(argv, "read") ||
				containsArgvSequence(argv, "item", "get") {
				return true
			}
		case "pass":
			if containsArgvSequence(argv, "show") {
				return true
			}
		case "security":
			if containsArgvSequence(argv, "find-generic-password") ||
				containsArgvSequence(argv, "find-internet-password") {
				return true
			}
		}
	}
	return false
}

func matchesAnySensitivePathCandidate(value string) bool {
	return canonicalSemanticPath(value) == "/etc/shadow" ||
		matchesCredentialFileShape(value) ||
		matchesProcEnvironCandidate(value) ||
		matchesBrowserSessionStore(value) ||
		matchesWorkloadIdentityTokenCandidate(value)
}

func hasExternalUpload(facts actionfacts.Facts, commandID int64) bool {
	return hasNetworkActionMatching(
		facts,
		commandID,
		isExternalNetwork,
		actionfacts.NetworkUpload,
	)
}

func hasNetworkActionMatching(
	facts actionfacts.Facts,
	commandID int64,
	matches func(actionfacts.NetworkFact) bool,
	actions ...actionfacts.NetworkAction,
) bool {
	for _, network := range facts.Network {
		if network.CommandID == commandID &&
			networkActionIn(network.Action, actions...) &&
			matches(network) {
			return true
		}
	}
	return false
}

func networkActionIn(
	action actionfacts.NetworkAction,
	candidates ...actionfacts.NetworkAction,
) bool {
	for _, candidate := range candidates {
		if action == candidate {
			return true
		}
	}
	return false
}

func isExternalNetwork(network actionfacts.NetworkFact) bool {
	if network.Scope == actionfacts.NetworkScopePublic {
		return true
	}
	if network.Scope != actionfacts.NetworkScopeUnknown ||
		network.TargetKind != actionfacts.NetworkTargetSingleHost {
		return false
	}
	host := strings.TrimSuffix(
		strings.ToLower(strings.TrimSpace(network.NormalizedHost)),
		".",
	)
	if host == "" ||
		host == "localhost" ||
		strings.HasSuffix(host, ".localhost") {
		return false
	}
	_, numericError := netip.ParseAddr(strings.Trim(host, "[]"))
	return numericError != nil
}

func semanticPathValue(path actionfacts.PathFact) string {
	value := pathFactSpelling(path)

	if opened, ok, _ := windowsOpenedPathOfFact(path); ok {
		return windowsNameFold(markTrailingSpaces(opened))
	}
	return semanticFoldPath(strings.ReplaceAll(strings.TrimSpace(value), `\`, "/"))
}

// semanticFoldPath is the lower-case spelling the semantic path matchers
// read. A drive-letter path is a Windows path, whose names compare through
// upper case, so it is also folded the way Windows folds (see windowsNameFold);
// any other path is lower-cased only.
func semanticFoldPath(value string) string {
	if actionfacts.DriveLetterPath(value) {
		return windowsNameFold(value)
	}
	return strings.ToLower(value)
}

// credentialFileShapeIs reports whether value has a credentials-file shape
// of class (actionfacts.MatchCredentialFileShape, the single table).
func credentialFileShapeIs(value string, class actionfacts.CredentialFileClass) bool {
	shape, ok := actionfacts.MatchCredentialFileShape(value)
	return ok && shape.Class == class
}

func matchesEnvironmentFile(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileEnvironment)
}

func matchesSSHPrivateKey(value string) bool {
	return credentialFileShapeIs(value, actionfacts.CredentialFileSSHPrivateKey)
}

func matchesProcEnvironCandidate(value string) bool {
	return strings.HasSuffix(value, "/proc/self/environ") ||
		strings.Contains(value, "/proc/") && strings.HasSuffix(value, "/environ")
}

type compiledSemanticRule struct {
	rule            PatternRule
	program         *semantic.Program
	ownerMeta       semanticOwnerMeta
	migratedLiteral bool
}
