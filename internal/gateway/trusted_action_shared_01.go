// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"crypto/sha256"
	"encoding/binary"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"io"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const hookParentScheduleSessionLimit = 1024

const hookParentSchedulePathLimit = 32

const hookParentScheduleCommandLimit = 32768

const hookParentScheduleOverflowBits = 1 << 22

const hookParentScheduleOverflowHashes = 4

const hookParentScheduleExactTTL = 30 * time.Minute

type hookParentScheduleSession struct {
	paths   map[string]struct{}
	unknown bool
	at      time.Time
}

type hookParentScheduleMemo struct {
	mu             sync.Mutex
	sessions       map[effectAliasKey]*hookParentScheduleSession
	overflowByHome map[string][]byte
}

var sessionHookParentSchedules hookParentScheduleMemo

var hookParentScheduleAbsolute = regexp.MustCompile(`/[-A-Za-z0-9_+@.]+(?:/[-A-Za-z0-9_+@.]+)*`)

func (m *hookParentScheduleMemo) remember(request trustedActionRequest) {
	key, ok := aliasKey(request)
	if !ok || request.aliasTwin || request.SkipLocalFilesystemResolution {
		return
	}
	command := agentHookConfigRawShellCommand(request.Input)
	if command == "" {
		return
	}
	paths, unknown, scheduled := hookParentScheduledPaths(command, request.Input.CWD, request.Input.ActiveHome)
	if !scheduled {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions == nil {
		m.sessions = make(map[effectAliasKey]*hookParentScheduleSession)
	}
	session := m.sessions[key]
	if session == nil {

		previouslyEvicted := m.overflowMightContainLocked(key)
		if len(m.sessions) >= hookParentScheduleSessionLimit {
			m.evictOldestLocked()
		}
		session = &hookParentScheduleSession{paths: make(map[string]struct{}), unknown: previouslyEvicted}
		m.sessions[key] = session
	}
	session.at = time.Now()
	if unknown || len(session.paths)+len(paths) > hookParentSchedulePathLimit {
		session.unknown = true
	}
	for _, path := range paths {
		if len(session.paths) >= hookParentSchedulePathLimit {
			break
		}
		session.paths[path] = struct{}{}
	}
}

func (m *hookParentScheduleMemo) mayCreate(request trustedActionRequest, parent string) bool {
	key, ok := aliasKey(request)
	if !ok {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	session := m.sessions[key]
	if session == nil {
		return m.overflowMightContainLocked(key)
	}
	if time.Since(session.at) > hookParentScheduleExactTTL {
		m.rememberOverflowLocked(key)
		delete(m.sessions, key)
		return true
	}
	if session.unknown {
		return true
	}
	parent = filepath.Clean(parent)
	for path := range session.paths {
		if path == parent || strings.HasPrefix(parent, path+string(filepath.Separator)) ||
			strings.HasPrefix(path, parent+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (m *hookParentScheduleMemo) evictOldestLocked() {
	var oldest effectAliasKey
	var oldestAt time.Time
	for key, session := range m.sessions {
		if oldestAt.IsZero() || session.at.Before(oldestAt) {
			oldest, oldestAt = key, session.at
		}
	}
	m.rememberOverflowLocked(oldest)
	delete(m.sessions, oldest)
}

// A full exact memo cannot forget a scheduled session: its delayed child may
// create a protected parent later. Keep a monotonic membership index within
// each home that has dropped sessions. A saturated home cannot make an
// unrelated home's ordinary writes look scheduled.
func (m *hookParentScheduleMemo) rememberOverflowLocked(key effectAliasKey) {
	if m.overflowByHome == nil {
		m.overflowByHome = make(map[string][]byte)
	}
	bits := m.overflowByHome[key.home]
	if bits == nil {
		bits = make([]byte, hookParentScheduleOverflowBits/8)
		m.overflowByHome[key.home] = bits
	}
	for _, bit := range hookParentScheduleOverflowPositions(key) {
		bits[bit/8] |= 1 << (bit % 8)
	}
}

func (m *hookParentScheduleMemo) overflowMightContainLocked(key effectAliasKey) bool {
	bits := m.overflowByHome[key.home]
	if bits == nil {
		return false
	}
	for _, bit := range hookParentScheduleOverflowPositions(key) {
		if bits[bit/8]&(1<<(bit%8)) == 0 {
			return false
		}
	}
	return true
}

func hookParentScheduleOverflowPositions(key effectAliasKey) [hookParentScheduleOverflowHashes]uint32 {
	h := sha256.New()
	var length [binary.MaxVarintLen64]byte
	for _, part := range [...]string{key.connector, key.session, key.home} {
		n := binary.PutUvarint(length[:], uint64(len(part)))
		_, _ = h.Write(length[:n])
		_, _ = io.WriteString(h, part)
	}
	sum := h.Sum(nil)
	var positions [hookParentScheduleOverflowHashes]uint32
	for i := range positions {
		positions[i] = binary.LittleEndian.Uint32(sum[i*4:]) & (hookParentScheduleOverflowBits - 1)
	}
	return positions
}

func hookParentScheduledPaths(command, cwd, home string) ([]string, bool, bool) {
	candidates := make(map[string]struct{})
	scheduled, unknown := false, false
	compound, mayMakeParent := false, false
	addCandidate := func(candidate string) {
		if len(candidate) > effectAliasMaxPathBytes || !filepath.IsAbs(candidate) {
			unknown = true
			return
		}
		if _, seen := candidates[candidate]; seen {
			return
		}
		if len(candidates) >= hookParentSchedulePathLimit {
			unknown = true
			return
		}
		candidates[candidate] = struct{}{}
	}
	var scan func(string, int, map[string]string)
	scan = func(script string, depth int, inherited map[string]string) {
		if depth > 4 || len(script) > hookParentScheduleCommandLimit {
			unknown, scheduled = true, true
			return
		}
		file, err := shellparse.ParseBashRawErr(script)
		if err != nil {
			unknown, scheduled = true, true
			return
		}
		functions := make(map[string]string, len(inherited))
		for name, body := range inherited {
			functions[name] = body
		}
		syntax.Walk(file, func(node syntax.Node) bool {
			decl, ok := node.(*syntax.FuncDecl)
			if !ok {
				return true
			}
			if decl.Name != nil {
				var body strings.Builder
				if syntax.NewPrinter().Print(&body, decl.Body) != nil {
					functions[decl.Name.Value] = ""
				} else {
					functions[decl.Name.Value] = body.String()
				}
			}
			return false
		})
		if len(file.Stmts) > 1 {
			compound = true
		}
		statements := 0
		syntax.Walk(file, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.FuncDecl:

				return false
			case *syntax.BinaryCmd:
				compound = true
			case *syntax.Stmt:
				statements++
				if statements > 1 {
					compound = true
				}
				if node.Background || node.Coprocess {
					scheduled, unknown = true, true
				}
			case *syntax.CallExpr:
				if len(node.Args) == 0 {
					return true
				}
				args, wrapped, opaque := hookParentExecutedWords(node.Args, home)
				if opaque {
					unknown, scheduled = true, true
					return true
				}
				program, fixed := hookpaths.StaticWord(args[0], home)
				if !fixed {
					unknown = true
					if len(functions) != 0 {
						scheduled = true
					}
				} else {
					if body, found := functions[program]; found && !wrapped {
						if body == "" {
							unknown, scheduled = true, true
						} else {
							scan(body, depth+1, functions)
						}
					}
					if program == "eval" && len(args) > 1 {
						words := make([]string, 0, len(args)-1)
						static := true
						for _, arg := range args[1:] {
							value, fixed := hookpaths.StaticWord(arg, home)
							if !fixed {
								static = false
								break
							}
							words = append(words, value)
						}
						if static {

							scan(strings.Join(words, " "), depth+1, functions)
						} else {
							unknown, scheduled = true, true
						}
					}
					mayMakeParent = mayMakeParent || hookParentDirectoryMaker(program)
					switch filepath.Base(program) {
					case "at", "batch", "crontab", "systemd-run":
						if hookParentScheduleListing(program, args, home) {
							break
						}

						scheduled, unknown = true, true
					}
				}
				for _, word := range args[1:] {
					value, fixed := hookpaths.StaticWord(word, home)
					if !fixed {
						unknown = true
						continue
					}
					for _, candidate := range hookParentScheduleAbsolute.FindAllString(value, -1) {
						addCandidate(candidate)
					}
					if filepath.Base(program) == "mkdir" && !strings.HasPrefix(value, "-") &&
						!filepath.IsAbs(value) && filepath.IsAbs(cwd) {
						addCandidate(cwd + string(filepath.Separator) + value)
					}
				}

				switch filepath.Base(program) {
				case "sh", "bash", "dash", "zsh", "ksh":
					for i := 1; i+1 < len(args); i++ {
						option, fixed := hookpaths.StaticWord(args[i], home)
						if !fixed || len(option) < 2 || option[0] != '-' || strings.HasPrefix(option, "--") ||
							!strings.ContainsRune(option[1:], 'c') {
							continue
						}
						script, fixed := hookpaths.StaticWord(args[i+1], home)
						if !fixed {
							unknown, scheduled = true, true
							break
						}
						scan(script, depth+1, nil)
						break
					}
				}
			}
			return true
		})
	}
	scan(command, 0, nil)
	if compound && mayMakeParent {
		scheduled = true
	}
	if !scheduled {
		return nil, false, false
	}
	paths := make(map[string]struct{})
	if !unknown {
		for candidate := range candidates {

			physical, reached := hookpaths.LinkTextWriteTarget(candidate)
			if !reached {
				unknown = true
				break
			}
			paths[filepath.Clean(physical)] = struct{}{}
		}
	}
	if len(paths) == 0 {
		unknown = true
	}
	result := make([]string, 0, len(paths))
	for path := range paths {
		result = append(result, path)
	}
	return result, unknown, true
}

// A complete command or builtin prefix dispatches the following words in the
// same shell. Keep query/unknown options at the outer call: they do not prove
// that the following word executes. The bound also covers nested prefixes.
func hookParentExecutedWords(words []*syntax.Word, home string) ([]*syntax.Word, bool, bool) {
	args, wrapped := words, false
	for depth := 0; len(args) > 1; depth++ {
		if depth >= 32 {
			return words, false, true
		}
		prefix, fixed := hookpaths.StaticWord(args[0], home)
		if !fixed || (prefix != "command" && prefix != "builtin") {
			break
		}
		rest := args[1:]
		if prefix == "command" {
			for len(rest) > 1 {
				option, fixed := hookpaths.StaticWord(rest[0], home)
				if !fixed {
					return words, false, false
				}
				if option == "-p" || option == "--" {
					rest = rest[1:]
					if option == "--" {
						break
					}
					continue
				}
				if strings.HasPrefix(option, "-") {
					return words, false, false
				}
				break
			}
		} else {
			option, fixed := hookpaths.StaticWord(rest[0], home)
			if !fixed {
				return words, false, false
			}
			if option == "--" && len(rest) > 1 {
				rest = rest[1:]
			} else if strings.HasPrefix(option, "-") {
				return words, false, false
			}
			name, fixed := hookpaths.StaticWord(rest[0], home)
			if !fixed || !actionfacts.ShellBuiltin(name) {
				return words, false, false
			}
		}
		if len(rest) == 0 {
			return words, false, false
		}
		args, wrapped = rest, true
	}
	return args, wrapped, false
}

// Listing a scheduler's queue does not submit a job. Keep the ordinary
// missing-parent decision for these complete, static query forms.
func hookParentScheduleListing(program string, args []*syntax.Word, home string) bool {
	if len(args) != 2 {
		return false
	}
	option, fixed := hookpaths.StaticWord(args[1], home)
	if !fixed {
		return false
	}
	switch filepath.Base(program) {
	case "at", "crontab":
		return option == "-l"
	}
	return false
}

func hookParentDirectoryMaker(program string) bool {
	switch filepath.Base(program) {
	case "mkdir", "gmkdir", "install", "ginstall", "cp", "gcp", "mv", "gmv",
		"rsync", "tar", "gtar", "bsdtar", "unzip":
		return true
	}
	return false
}

const maxSandboxGuestCandidateDirs = 64

const maxSandboxGuestOwnShellFolders = 256

const maxSandboxGuestPlacements = maxSandboxGuestPlacedChildren * maxSandboxGuestCandidateDirs

type guestPlacement struct {
	text, cwd string
	candidate bool
}

type guestPending struct {
	text, cwd string
	candidate bool
	// seq is the reading's place in the order the pass lists its readings
	// (guestCollect).
	seq int
}

type guestKey struct{ text, cwd string }

type guestPlacementPlan struct {
	authoritative bool
	// whole and wholeCut are the placements of an authoritative call.
	whole    []guestPlacement
	wholeCut bool
	// The passes of any other call: the simple commands, the top-level
	// statements and every call of the script the split did not read
	// (calls), with the folders the walk ended with (dirs, targets) and the
	// place each folder is known from (known). rest is false when the call
	// has no top-level or script-call pass (no command text, or one over
	// agentHookConfigMaxPlacedBytes). byPosition reports a call the laptop
	// guard places statement by statement.
	simples        []guestPending
	simplesDropped bool
	rest           bool
	top            []guestPending
	calls          []guestScriptCall
	// keyCalls are the script calls the split read whose text may read a
	// key (guestCandidateMayReadKey), and lateTargets marks each cd target
	// (targets) the split's own walk never reached: a target only a cd the
	// split does not run reaches (an uncalled function's body). The split
	// read a keyCall in the folders it knew, so such a target is one more
	// candidate folder for it from the place the target is known
	// (rel-1-0-10:GAP-2246).
	keyCalls      []guestScriptCall
	lateTargets   []bool
	dirs, targets []string
	known         map[string]int
	byPosition    bool
	// overBudget is trustedCallOverStatementBudget of the call as the hook
	// sent it, worked out once when a statement-budget placement asks.
	overBudget     func() bool
	overBudgetOnce sync.Once
	overBudgetSet  bool
}

// newGuestPlacementPlan walks input and facts for the guest placement.
// split is the simple-command split (actionfacts.SimpleCommands when nil):
// the call's own split serves the walk and the statement budget both.
// analyze reads a call sent as tool arguments as its command
// (actionfacts.Analyze when nil).
func newGuestPlacementPlan(input actionfacts.Input, facts actionfacts.Facts,
	split func(actionfacts.Input, actionfacts.Facts) []actionfacts.SimpleCommand,
	analyze func(actionfacts.Input) actionfacts.Facts) *guestPlacementPlan {
	if split == nil {
		split = actionfacts.SimpleCommands
	}
	if analyze == nil {
		analyze = actionfacts.Analyze
	}
	plan := &guestPlacementPlan{}
	if facts.Authoritative() {
		plan.authoritative = true
		plan.whole, plan.wholeCut = guestAuthoritativePlacements(input, split(input, facts))
		return plan
	}
	sent, sentFacts, swapped := input, facts, false
	if input.Command == "" {
		if command, ok := trustedBashCommandInput(input); ok {
			input.Command, input.Args, input.Argv = command, nil, nil
			facts = analyze(input)
			swapped = true
		}
	}
	simples := split(input, facts)
	plan.overBudget = func() bool {
		if swapped {
			return trustedCallOverStatementBudgetWith(sent, sentFacts, split(sent, sentFacts))
		}
		return trustedCallOverStatementBudgetWith(sent, sentFacts, simples)
	}
	type key = guestKey
	// dirs are the directories the call's commands run in, targets the cd
	// targets no command is read in yet; each keeps its first
	// maxSandboxGuestCandidateDirs entries, the guest's directory first
	// (substrate-1 GAP-0499). Past the bound a folder that may hold
	// protected files (guestDirFirst: the home, a hidden folder such as
	// ~/.ssh) takes the place of the last plain one kept: cd .cache; $CMD;
	// cd s0; ...; cd s6 lists 2^7 plain folders, and the cd ../.ssh after
	// them was never kept, so the authorized_keys write there was not read
	// where the laptop blocks (substrate-1 GAP-0628).
	// keepClean is keep of a clean absolute folder, which it does not clean
	// again: a cd chain of an 8 KB call makes folders of kilobytes, and
	// cleaning each of the thousands guestKnownFolders offers rescanned
	// them all (rel-1-0-10:GAP-2249).
	var keepClean func(list []string, dir string) []string
	keep := func(list []string, dir string) []string {
		if !path.IsAbs(dir) {
			return list
		}
		return keepClean(list, path.Clean(dir))
	}
	first := func(dir string) bool { return guestDirFirst(dir, input.ActiveHome) }
	keepClean = func(list []string, dir string) []string { return guestKeepFolder(list, dir, first) }
	var dirs, targets []string
	dirs = keep(dirs, input.CWD)
	targets = keep(targets, input.CWD)

	arrivals := 0

	collect := func(list []guestPending, listed map[key]int, plain *[]int, dropped *bool, reading guestPending) []guestPending {
		return guestCollect(list, listed, plain, dropped, &arrivals, reading)
	}

	simplesListed := map[key]int{}
	var simplesPlain []int

	stoodIn, standing := "", false

	splitRead := map[string]bool{}

	followed := map[string]int{}
	previous := ""
	settle := func(simple actionfacts.SimpleCommand) {
		if !standing || simple.OtherFolder {
			return
		}
		standing = false
		if !simple.UnresolvedFolder && path.IsAbs(simple.CWD) && path.Clean(simple.CWD) != stoodIn {
			targets = keep(targets, stoodIn)
			return
		}
		dirs = keep(dirs, stoodIn)
	}
	cdMemo := newGuestCDMemo(input.ActiveHome)
	for _, simple := range simples {
		settle(simple)
		if guestPlacementSkips(simple) {
			continue
		}
		splitRead[simple.Text] = true
		cwd := simple.CWD
		if path.IsAbs(cwd) {
			plan.simples = collect(plan.simples, simplesListed, &simplesPlain, &plan.simplesDropped, guestPending{simple.Text, cwd, false, 0})
		}
		for _, dir := range dirs {
			plan.simples = collect(plan.simples, simplesListed, &simplesPlain, &plan.simplesDropped, guestPending{simple.Text, dir, false, 0})
		}
		for _, dir := range targets {
			plan.simples = collect(plan.simples, simplesListed, &simplesPlain, &plan.simplesDropped, guestPending{simple.Text, dir, true, 0})
		}
		bases := slices.Concat(dirs, targets)
		if path.IsAbs(cwd) {
			bases = []string{cwd}
		}

		reading := cdMemo.reading(simple.Text)
		switch {
		case reading.changes:
			targets = keep(targets, cwd)
		case simple.OtherFolder || simple.UnresolvedFolder || simple.LastStageOrBackground || !path.IsAbs(cwd):
			dirs = keep(dirs, cwd)
		default:
			stoodIn, standing = path.Clean(cwd), true
		}
		var moved []string
		if reading.moves {
			moved = guestCDJoin(reading.operand, bases, input.ActiveHome)
		}
		for _, target := range moved {
			targets = keep(targets, target)
		}
		if !simple.OtherFolder && simple.Text != previous && (simple.ResolvedVariable || simple.UnresolvedBoundVariable || simple.LoginGuess) {
			for _, dir := range moved {
				followed[path.Clean(dir)]++
			}
		}
		previous = simple.Text
	}
	if standing {
		dirs = keep(dirs, stoodIn)
	}
	command := input.Command
	if command == "" || len(command) > agentHookConfigMaxPlacedBytes {
		return plan
	}
	plan.rest = true

	if statements, ok := hookpaths.TopLevelStatements(command, input.CWD, input.ActiveHome); ok {
		plan.byPosition = len(statements) != 0 && hookpaths.ChangesDirectory(command)
		for _, statement := range statements {
			if path.IsAbs(statement.Dir) {
				plan.top = append(plan.top, guestPending{statement.Command, statement.Dir, false, 0})
			}
		}
	}

	scriptCalls, cdpath := guestScriptCalls(command, input.ActiveHome)
	splitTargets := targets
	var known map[string]int
	var looped []string
	targets, known, looped = guestKnownFoldersLooped(scriptCalls, dirs, targets, followed, input.CWD, input.ActiveHome, cdpath, cdMemo)

	for _, dir := range looped {
		if _, ok := known[dir]; ok {
			dirs = keep(dirs, dir)
		}
	}
	for _, call := range scriptCalls {
		if !splitRead[call.text] {
			plan.calls = append(plan.calls, call)
		} else if guestCandidateMayReadKey(call.text) {
			plan.keyCalls = append(plan.keyCalls, call)
		}
	}
	if len(plan.keyCalls) != 0 {
		plan.lateTargets = make([]bool, len(targets))
		for at, dir := range targets {
			plan.lateTargets[at] = !slices.Contains(splitTargets, dir)
		}
		if !slices.Contains(plan.lateTargets, true) {
			plan.keyCalls, plan.lateTargets = nil, nil
		}
	}
	plan.dirs, plan.targets, plan.known = dirs, targets, known
	return plan
}

// guestAuthoritativePlacements places the simple commands of a call the
// analysis read in full (guestPlacementPlan).
func guestAuthoritativePlacements(input actionfacts.Input, simples []actionfacts.SimpleCommand) (placements []guestPlacement, cut bool) {
	type key struct{ text, cwd string }
	seen := map[key]bool{}

	statements := map[string]bool{}
	for _, simple := range simples {
		cwd := simple.CWD
		if guestPlacementSkips(simple) || !path.IsAbs(cwd) || cwd == input.CWD {
			continue
		}
		if seen[key{simple.Text, cwd}] {
			continue
		}
		if !statements[simple.Text] {
			if len(statements) == maxSandboxGuestPlacedChildren {
				return placements, true
			}
			statements[simple.Text] = true
		}
		if len(placements) == maxSandboxGuestPlacements {
			return placements, true
		}
		seen[key{simple.Text, cwd}] = true
		placements = append(placements, guestPlacement{text: simple.Text, cwd: cwd})
	}
	return placements, false
}
