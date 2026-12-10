// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/toolshape"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// windowsTarget reports whether the machine the call runs on is a Windows
// one. The gateway on Windows serves Windows hooks only. Elsewhere the target
// is Windows when its home or working directory, or the one the hook reported,
// is written as a Windows path (a drive letter or a UNC share); a directory that starts with a slash is a
// POSIX one, and /mnt/c below it is a Windows drive mounted into the Linux
// tree (WSL), not a Windows root, so no drive-less Windows reading applies to
// a path of that target.
func windowsTarget(facts actionfacts.Facts) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	for _, dir := range []string{facts.ActiveHome, facts.CWD} {
		if _, _, ok := windowsVolumeAndNames(dir); ok && !strings.HasPrefix(dir, "/") {
			return true
		}
	}
	return facts.CurrentWindowsDrive != ""
}

// reportedWindowsDrive is the drive of the directory a hook payload reported,
// empty when it names none. Off Windows, a directory that starts with a slash
// is a POSIX one (/mnt/c/proj is a mounted drive inside the Linux tree), so it
// names no drive.
func reportedWindowsDrive(reportedCWD string) string {
	if runtime.GOOS != "windows" && strings.HasPrefix(reportedCWD, "/") {
		return ""
	}
	drive, _, _ := windowsVolumeAndNames(reportedCWD)
	return drive
}

// windowsPath reads a Windows spelling of a path that is, or is below, one of
// the folders of the layout. See windowsVolumeAndNames for the spellings. A
// path with no drive is on the current drive; when the working directory is
// not given it is read on every drive, the protective side.
func (l machineLayout) windowsPath(value, current string, currentKnown bool) bool {
	drive, names, ok := windowsVolumeAndNames(value)
	if !ok {
		return false
	}
	if drive == "" && currentKnown {
		if current == "" {
			return false
		}
		drive = current
	}
	for _, folder := range l.windows {
		if folder.holds(drive, names) {
			return true
		}
	}
	return false
}

// holds reports a path on drive (empty when it is on any drive) whose leading
// names are those of the folder, each by its long name or its 8.3 short name.
func (f windowsMachineFolder) holds(drive string, names []string) bool {
	if drive != "" && f.drive != drive || len(names) < len(f.names) {
		return false
	}
	for i, name := range f.names {
		if names[i] != name && !windowsShortNameOf(names[i], name) {
			return false
		}
	}
	return true
}

// windowsVolumeAndNames reads a Windows spelling of an absolute path: C:\ or
// C:/, the \\?\ and \\.\ namespaces, a \\host\C$ administrative share, a path
// on the current drive (\dir, drive empty), and the /c/ , /mnt/c/ and
// /cygdrive/c/ forms of a POSIX shell on Windows. A relative path is not
// absolute, so it is not a machine path whatever its names. Names are
// returned lower case, without trailing dots and spaces and without a stream
// suffix, as NTFS compares them, with . and .. applied. This holds under the
// \\?\ , \\.\ and \\?\UNC\ prefixes too, although those skip Windows name
// normalization and can name a distinct DefenseClaw. or "DefenseClaw " folder:
// a machine path is read by its trimmed, case folded names under every prefix,
// so such a spelling is protected and an ordinary file there is a documented
// false block (nobody keeps project files in a look-alike machine folder). The
// OS ACLs on ProgramData and the judge cover any spelling this does not read.
func windowsVolumeAndNames(value string) (drive string, names []string, ok bool) {
	slashed := strings.ReplaceAll(value, `\`, "/")

	namespaced := false
	if rest, found := strings.CutPrefix(slashed, "//?/"); found {
		slashed, namespaced = rest, true
	} else if rest, found := strings.CutPrefix(slashed, "//./"); found {
		slashed, namespaced = rest, true
	}

	unc := !namespaced && strings.HasPrefix(slashed, "//") && !strings.HasPrefix(slashed, "///")
	rooted := !namespaced && strings.HasPrefix(slashed, "/") && !unc
	if namespaced && len(slashed) >= 4 && strings.EqualFold(slashed[:4], "unc/") {
		slashed, unc = "//"+slashed[4:], true
	}
	shellDrive, shellRest := posixShellDrive(slashed)
	var rest string
	switch {
	case unc:

		parts := strings.SplitN(slashed[2:], "/", 3)
		if len(parts) < 3 {
			return "", nil, false
		}

		share := strings.TrimRight(parts[1], ". ")
		if len(share) != 2 || share[1] != '$' || !isASCIILetterByte(share[0]) {
			return "", nil, false
		}
		drive, rest = strings.ToLower(share[:1]), parts[2]
	case len(slashed) >= 3 && isASCIILetterByte(slashed[0]) && slashed[1] == ':' && slashed[2] == '/':
		drive, rest = strings.ToLower(slashed[:1]), slashed[3:]
	case len(slashed) >= 3 && slashed[0] == '/' && isASCIILetterByte(slashed[1]) && slashed[2] == '/':
		drive, rest = strings.ToLower(slashed[1:2]), slashed[3:]
	case shellDrive != "":
		drive, rest = shellDrive, shellRest
	case rooted:

		rest = slashed[1:]
	default:
		return "", nil, false
	}
	for _, name := range strings.Split(rest, "/") {
		if before, _, found := strings.Cut(name, ":"); found {
			name = before
		}
		if name != "." && name != ".." {
			name = strings.TrimRight(name, ". ")
		}
		switch name {
		case "", ".":
		case "..":
			if len(names) > 0 {
				names = names[:len(names)-1]
			}
		default:
			names = append(names, strings.ToLower(name))
		}
	}
	return drive, names, true
}

// posixShellDrive splits a /mnt/c/ or /cygdrive/c/ path (a POSIX shell on
// Windows) into its lower case drive letter and the path below the drive; the
// drive is empty for any other path.
func posixShellDrive(slashed string) (drive, rest string) {
	for _, prefix := range []string{"/mnt/", "/cygdrive/"} {
		if tail, found := strings.CutPrefix(slashed, prefix); found && len(tail) >= 2 && isASCIILetterByte(tail[0]) && tail[1] == '/' {
			return strings.ToLower(tail[:1]), tail[2:]
		}
	}
	return "", ""
}

// windowsShortNameOf reports the 8.3 short form NTFS gives a long name: its
// first six characters without spaces, a tilde and a number (DEFENS~1 for
// DefenseClaw, PROGRA~1 for Program Files). A name that is already 8.3 has no
// short form, and a stem of any other length is not one NTFS makes.
func windowsShortNameOf(name, long string) bool {
	compact := strings.ReplaceAll(long, " ", "")
	if len(long) <= 8 && compact == long {
		return false
	}
	stem, number, found := strings.Cut(name, "~")
	return found && integrityDecimal(number) && stem == compact[:min(6, len(compact))]
}

func isASCIILetterByte(b byte) bool {
	return b >= 0x41 && b <= 0x5a || b >= 0x61 && b <= 0x7a
}

// nonShellToolApplies reports a call the typed shell and file-tool paths do
// not already read: not a shell call and not a tool actionfacts has argument
// semantics for. A tool the connector reports under an MCP server is never one
// of the agent's own tools, whatever its bare name.
func nonShellToolApplies(request trustedActionRequest, mcpServer string) bool {
	tool := request.Input.Tool
	if tool == "" || request.Input.Command != "" || len(request.Input.Argv) != 0 || trustedShimArgvTool(tool) {
		return false
	}
	if mcpServer == "" && actionfacts.KnownTool(tool) && !toolshape.HasFileURIArg(request.Input.Args) {
		return false
	}
	if _, ok := connector.ShellCommandArgs(request.Connector, tool, request.Input.Args); ok {
		return false
	}
	if _, _, ok := connector.TrustedShellArgs(request.Connector, tool, request.Input.Args); ok {
		return false
	}
	return true
}

// withOverLimitTwinFindings adds the findings of a bounded twin: its blocks
// as withTwinProvenBlocks counts them, and the rules it only records.
func withOverLimitTwinFindings(findings, twin []RuleFinding) []RuleFinding {
	findings = withTwinProvenBlocks(findings, twin)
	_, twin = withEffectsFoldedEitherWay(findings, twin)
	for _, finding := range twin {
		if finding.RuleID == uncertainEffectRuleID && finding.Proof.Reach == decide.ReachUncertainEffect {
			if !slices.ContainsFunc(findings, func(f RuleFinding) bool { return f.RuleID == finding.RuleID }) {
				findings = append(findings, finding)
			}
			continue
		}
		if finding.contributesToEnforcement() {
			continue
		}
		if finding.Proof.Source != decide.SourceEffects {
			if finding.RuleID == parseFailureRuleID && finding.Title == argvBodyUncheckedTitle {

				findings = withSimpleCommandFindings(findings, []RuleFinding{finding})
				continue
			}

			findings = withReadingFinding(findings, finding)
			continue
		}
		if !slices.ContainsFunc(findings, func(f RuleFinding) bool { return f.RuleID == finding.RuleID }) {
			findings = append(findings, finding)
		}
	}
	return dropRedundantUncertainEffect(findings)
}

const psBoundValueMaxRunes = 8 << 10

const psBoundAlternatives = 64

const psBoundExactValues = 8

const psBoundCombinations = 4 * psBoundAlternatives

const psBoundTextMaxBytes = 4 * psBoundValueMaxRunes

const psBoundLoopRounds = 2

type psBindings map[string][]string

func (b psBindings) clone() psBindings {
	c := make(psBindings, len(b))
	for name, values := range b {
		c[name] = values
	}
	return c
}

func (b psBindings) size() int {
	n := 0
	for _, values := range b {
		n += len(values)
	}
	return n
}

type psMerger struct {
	home, cwd string
	links     map[string]bool
	// mentions, when set, reports text whose paths the mention scan places
	// in the active state although they do not spell DefenseClaw (a link
	// onto the state directory, which only the file system shows). The
	// reading then follows that text as well (psMerger.namesState).
	mentions func(text string) bool
}

// namesState reports text the reading follows: text that spells DefenseClaw,
// or text the mention scan places in the active state.
func (m psMerger) namesState(text string) bool {
	return strings.Contains(strings.ToLower(text), "defenseclaw") || m.mentions != nil && m.mentions(text)
}

// namesStateValue is namesState for a value a variable is bound to, judged as
// the path a write of it opens.
func (m psMerger) namesStateValue(value string) bool {
	return strings.Contains(strings.ToLower(value), "defenseclaw") ||
		m.mentions != nil && m.mentions("Set-Content -LiteralPath "+managed.PowerShellLiteral(value)+" -Value x")
}

func newPSMerger(home, cwd string, targets map[string]string) psMerger {
	return psMerger{home: home, cwd: cwd, links: psLinkSpellings(targets, cwd)}
}

// psLinkKey is a path as the link set holds it: lower case, backslashes, no
// trailing separator.
func psLinkKey(path string) string {
	return strings.ToLower(strings.TrimRight(strings.ReplaceAll(path, "/", `\`), `\`))
}

// psLinkSpellings returns the paths (psLinkKey) that the resolved-target map
// of the hook client places somewhere other than where they are spelled:
// links and hard links onto other files, directories and the paths of client
// facts about them, also as a relative spelling resolved against cwd.
func psLinkSpellings(targets map[string]string, cwd string) map[string]bool {
	var links map[string]bool
	for key, target := range targets {
		path := key
		if strings.HasPrefix(path, "\x00") {

			i := strings.IndexByte(path, ':')
			if i < 0 {
				continue
			}
			path = path[i+1:]
		}
		if path == "" || psLinkKey(path) == psLinkKey(target) {
			continue
		}
		if links == nil {
			links = map[string]bool{}
		}
		links[psLinkKey(path)] = true
		if abs, ok := psResolveRelative(cwd, path); ok {
			links[psLinkKey(abs)] = true
		}
	}
	return links
}

// psResolveRelative returns a relative path of plain segments (no drive, not
// rooted, no stream) as the absolute path it names under the drive path cwd.
func psResolveRelative(cwd, path string) (string, bool) {
	if len(cwd) < 3 || cwd[1] != ':' || strings.ContainsRune(path, ':') {
		return "", false
	}
	path = strings.ReplaceAll(path, "/", `\`)
	for strings.HasPrefix(path, `.\`) {
		path = path[2:]
	}
	if path == "" || path == "." || strings.HasPrefix(path, `\`) {
		return "", false
	}
	return strings.TrimRight(cwd, `\/`) + `\` + path, true
}

// pinned reports a value that can stand for a path the hook client placed
// somewhere else (a link onto other state): the link itself, a path under it,
// or a path text appended to the value completes to it (a directory that holds
// the link, a name cut short). Where such a path lands cannot be read from its
// shape, so it is never merged with another value. A sibling name that only
// starts with the link text and goes on in the same segment (the link name
// with more name after it) is another name and is not pinned.
func (m psMerger) pinned(value string) bool {
	if len(m.links) == 0 {
		return false
	}
	candidates := []string{psLinkKey(value)}
	if abs, ok := psResolveRelative(m.cwd, value); ok {
		candidates = append(candidates, psLinkKey(abs))
	}
	for _, candidate := range candidates {
		for link := range m.links {
			if strings.HasPrefix(link, candidate) || psIsOrUnderLink(candidate, link) {
				return true
			}
		}
	}
	return false
}

// psIsOrUnderLink reports a path key that is the link or goes on below it.
// The link name followed by dots or blanks is the same name (Windows drops
// them), and a stream suffix or a separator after it goes on below the link.
// Any other text after the link name is a sibling name, not a path under it.
func psIsOrUnderLink(path, link string) bool {
	if !strings.HasPrefix(path, link) {
		return false
	}
	rest := strings.TrimLeft(path[len(link):], ". ")
	return rest == "" || rest[0] == '\\' || rest[0] == ':'
}

// psAddValue returns values with value added when it is new. From
// psBoundExactValues values on, a value the proof cannot tell from one it
// holds (psMerger.signature) is that value; a new value that does not fit
// below psBoundAlternatives is dropped and sets *overflow.
func psAddValue(values []string, value string, m psMerger, overflow *bool) []string {
	if slices.Contains(values, value) {
		return values
	}
	if len(values) >= psBoundExactValues {
		if signature, ok := m.signature(value); ok {
			for _, held := range values {
				if held, ok := m.signature(held); ok && held == signature {
					return values
				}
			}
		}
	}
	if len(values) >= psBoundAlternatives {
		*overflow = true
		return values
	}
	return append(values[:len(values):len(values)], value)
}

// signature identifies a value the proof reads the same as every value with
// its signature: a path of plain segments that is not in DefenseClaw state
// and that the hook client did not find to be a link. Such a path, and any
// path made from it by appending text (a child, a ".." walk back up and down
// a name), is judged only by how many segments it has, how many of its
// leading segments the home shares (that decides where a walk up lands
// against the state directory) and whether it ends in a separator. A drive
// path, a relative path (resolved against the working directory) and a path
// under a remote server and share (a walk up stops at the share) are such
// paths. Anything else (a variable, a wildcard, a short name, a stream, a
// rooted path, a local server or administrative share, a segment that names
// the state directory or could be completed to it) has no signature and is
// held on its own.
func (m psMerger) signature(value string) (string, bool) {
	if m.pinned(value) {
		return "", false
	}
	trailing := strconv.FormatBool(strings.HasSuffix(value, `\`) || strings.HasSuffix(value, "/"))
	if segments, ok := psRemotePathSegments(value); ok {
		return "unc/" + strconv.Itoa(len(segments)) + "/" + trailing, true
	}
	if abs, ok := psResolveRelative(m.cwd, value); ok {
		value = abs
	}
	homeParts := strings.Split(strings.ToLower(strings.TrimRight(strings.ReplaceAll(m.home, "/", `\`), `\`)), `\`)
	parts, ok := psPlainPathSegments(value)
	if !ok {
		return "", false
	}
	shared := 0
	for shared < len(homeParts) && shared < len(parts) && homeParts[shared] == strings.ToLower(parts[shared]) {
		shared++
	}
	return strconv.Itoa(len(parts)) + "/" + strconv.Itoa(shared) + "/" + trailing, true
}

// psASCIILetter reports an ASCII letter.
func psASCIILetter(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// psPlainPathSegments splits an absolute drive path of plain segments.
func psPlainPathSegments(value string) ([]string, bool) {
	if len(value) < 3 || value[1] != ':' || value[2] != '\\' && value[2] != '/' || !psASCIILetter(rune(value[0])) {
		return nil, false
	}
	parts := strings.Split(strings.TrimRight(strings.ReplaceAll(value, "/", `\`), `\`), `\`)
	for _, part := range parts[1:] {
		if !psPlainSegment(part) {
			return nil, false
		}
	}
	return parts, true
}

// psPlainSegment reports a path segment that is not, and cannot be completed
// to, the state directory (.defenseclaw: a name that holds it and goes on,
// such as .defenseclaw_notes, is another name) or a name that stands for it
// (a trailing dot or blank, a short name, a stream), and has no character the
// proof reads specially.
func psPlainSegment(part string) bool {
	if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
		strings.HasPrefix(".defenseclaw", strings.ToLower(part)) {
		return false
	}
	for _, c := range part {
		if !psASCIILetter(c) && (c < '0' || c > '9') && !strings.ContainsRune("_-. ()+#@,=", c) {
			return false
		}
	}
	return true
}

// psRemotePathSegments splits the part of a UNC path below its share when the
// server is a remote name and the share is not administrative. A walk up
// from such a path stops at the share, so only how many segments it has
// matters.
func psRemotePathSegments(value string) ([]string, bool) {
	value = strings.ReplaceAll(value, "/", `\`)
	if !strings.HasPrefix(value, `\\`) {
		return nil, false
	}
	parts := strings.Split(strings.TrimRight(value[2:], `\`), `\`)
	if len(parts) < 3 {
		return nil, false
	}
	server := strings.ToLower(parts[0])
	if server == "." || server == "localhost" || strings.HasPrefix(server, "127.") || strings.HasPrefix(server, "0.") ||
		!psPlainSegment(server) || strings.ContainsAny(server, " ()") {
		return nil, false
	}
	for _, part := range parts[1:] {
		if !psPlainSegment(part) {
			return nil, false
		}
	}
	return parts[2:], true
}

// psUnionBindings returns what a variable can hold after either path: every
// value it holds on one path or the other.
func psUnionBindings(a, b psBindings, m psMerger, overflow *bool) psBindings {
	out := a.clone()
	for name, values := range b {
		merged := out[name]
		for _, value := range values {
			merged = psAddValue(merged, value, m, overflow)
		}
		out[name] = merged
	}
	return out
}

// psBindStaticValues returns the readings of a PowerShell command in which a
// variable that earlier assignments bound to a string is replaced by the
// string, one reading per way control flow can have bound it. A call that
// writes $path after $path = "<state file>" writes the state file as much as
// one that spells it, so the state-write proof reads both (the literal
// spelling was proven, the bound one was only a rule match that observe mode
// downgrades).
//
// Only values that name DefenseClaw state are tracked (psMerger.namesState),
// so ordinary scripts are read unchanged. A value is a single- or
// double-quoted string or here-string whose expansions are bound variables or
// the user home ($HOME, $env:USERPROFILE), or a bound variable; any other
// right-hand side, compound assignment or unresolvable expansion makes the
// variable unknown from there on. Strings that PowerShell does not expand
// (single-quoted, here-strings) and comments are copied unchanged.
//
// Control flow keeps every executable alternative. A block that may run (an
// if, a loop, a script block) leaves the variable holding what it held before
// or what the block left; an if with an else leaves what its branches left;
// a branch whose condition is the constant $false never runs, so what it
// binds and what it reads are not counted. A block is read twice when its
// first pass binds something new, so a value bound late in a loop reaches an
// earlier use in the next round. A block proven on one reading counts;
// nothing else does. A value past a bound sets budget.over.
func psBindStaticValues(command string, merge psMerger, budget *psBudget) (readings []string) {
	if !strings.ContainsRune(command, '$') || !merge.namesState(command) {
		return nil
	}
	r := []rune(command)
	readingCount := 1
	for choice := 0; choice < readingCount && choice < psBoundAlternatives; choice++ {
		binder := &psBinder{r: r, scan: newPSScan(r, budget), budget: budget, merge: merge, choice: choice, readings: 1}
		binder.run(0, psBindings{}, false)

		if binder.overflow {
			budget.over = true
		}
		if budget.over {
			return nil
		}
		readingCount = max(readingCount, binder.readings)
		text := string(binder.out)
		if !binder.changed || text == command {
			continue
		}
		if !slices.Contains(readings, text) {
			readings = append(readings, text)
		}
	}
	return readings
}

type psBinder struct {
	r        []rune
	scan     *psStateScan
	budget   *psBudget
	merge    psMerger
	choice   int
	readings int // most values any one use could read
	changed  bool
	out      []rune
	dead     int  // depth of the never-run blocks being read: nothing binds or expands there
	overflow bool // a value, a loop pass or a combination past its bound was dropped
}

type psBindChain struct {
	before  psBindings
	ends    []psBindings
	sealed  bool // a branch that always runs was read; later branches never do
	hasElse bool
}

type psPendingBlock struct {
	kind, cond string
	after      int // index after the keyword and its condition
}

func (b *psBinder) put(text []rune) {
	b.scan.account(len(text))
	b.out = append(b.out, text...)
}
