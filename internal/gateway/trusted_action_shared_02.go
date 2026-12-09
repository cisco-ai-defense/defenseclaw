// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// placements places the plan's readings, each pass in turn
// (guestPlacementPlan); statementBudget cuts a pass of a call over the
// laptop's statement budget at maxSandboxGuestPlacedChildren statements and
// reads each script call only in the folders known at its own place
// (byPosition).
func (plan *guestPlacementPlan) placements(statementBudget bool) (placements []guestPlacement, cut bool) {
	if plan.authoritative {
		return slices.Clone(plan.whole), plan.wholeCut
	}
	overBudget := false
	if statementBudget {
		plan.overBudgetOnce.Do(func() { plan.overBudgetSet = plan.overBudget() })
		overBudget = plan.overBudgetSet
	}
	type key = guestKey
	// seen and placements are made at the size of the passes' lists
	// (start), which are all known before the first reading is placed: grown
	// a reading at a time, they were made several times over, a quarter of
	// what rd-dyn-64-60's walk allocated (rel-1-0-10:GAP-2226).
	var seen map[key]int
	hint := 0
	start := func(size int) {
		hint = min(size, maxSandboxGuestPlacements)
		seen = make(map[key]int, hint)
	}
	// pass counts the statements and readings of one pass.
	type pass struct {
		statements map[string]bool
		read       int
	}
	place := func(p *pass, text, cwd string, candidate bool) bool {
		if at, ok := seen[key{text, cwd}]; ok {
			placements[at].candidate = placements[at].candidate && candidate
			return true
		}
		if !p.statements[text] {
			if overBudget && len(p.statements) == maxSandboxGuestPlacedChildren {
				return false
			}
			p.statements[text] = true
		}
		if p.read == maxSandboxGuestPlacements {
			return false
		}
		p.read++
		seen[key{text, cwd}] = len(placements)
		if placements == nil {

			placements = make([]guestPlacement, 0, hint)
		}
		placements = append(placements, guestPlacement{text: text, cwd: cwd, candidate: candidate})
		return true
	}

	placeAll := func(p *pass, list []guestPending) bool {
		var firsts []int
		for at, reading := range list {
			if guestReadingFirst(reading.text) {
				firsts = append(firsts, at)
			}
		}
		ordered := slices.Clone(firsts)
		slices.SortFunc(ordered, func(a, b int) int { return list[a].seq - list[b].seq })
		for _, at := range ordered {
			if !place(p, list[at].text, list[at].cwd, list[at].candidate) {
				return false
			}
		}
		next := 0
		for at, reading := range list {
			if next < len(firsts) && firsts[next] == at {
				next++
				continue
			}
			if !place(p, reading.text, reading.cwd, reading.candidate) {
				return false
			}
		}
		return true
	}

	if !plan.rest {
		start(len(plan.simples))
		simplesCut := !placeAll(&pass{statements: map[string]bool{}}, plan.simples) || plan.simplesDropped
		return placements, simplesCut
	}

	byPosition := statementBudget || plan.byPosition
	var callReadings []guestPending
	callsDropped, callsListed, arrivals := false, map[key]int{}, 0
	var callsPlain []int

	firstPlaces := func(dirs []string) []int {
		places := make([]int, len(dirs))
		if byPosition {
			for at, dir := range dirs {
				places[at] = plan.known[dir]
			}
		}
		return places
	}
	dirsKnown, targetsKnown := firstPlaces(plan.dirs), firstPlaces(plan.targets)

	offered := map[string]int{}
	for _, call := range plan.calls {
		last, again := offered[call.text]
		if !again || call.at > last {
			offered[call.text] = call.at
		}
		if again && (!byPosition || call.at <= last) {
			continue
		}
		fresh := func(place int) bool {
			if !byPosition {
				return true
			}
			return place <= call.at && (!again || place > last)
		}
		for at, dir := range plan.dirs {
			if fresh(dirsKnown[at]) {
				callReadings = guestCollect(callReadings, callsListed, &callsPlain, &callsDropped, &arrivals, guestPending{call.text, dir, false, 0})
			}
		}

		if callsDropped && len(callReadings) >= maxSandboxGuestPlacements && !guestReadingFirst(call.text) {
			continue
		}
		for at, dir := range plan.targets {
			if fresh(targetsKnown[at]) {
				callReadings = guestCollect(callReadings, callsListed, &callsPlain, &callsDropped, &arrivals, guestPending{call.text, dir, true, 0})
			}
		}
	}

	if statementBudget {
		for _, call := range plan.keyCalls {
			for at, dir := range plan.targets {
				if plan.lateTargets[at] && targetsKnown[at] <= call.at {
					callReadings = guestCollect(callReadings, callsListed, &callsPlain, &callsDropped, &arrivals, guestPending{call.text, dir, true, 0})
				}
			}
		}
	}
	start(len(plan.simples) + len(plan.top) + len(callReadings))
	simplesCut := !placeAll(&pass{statements: map[string]bool{}}, plan.simples) || plan.simplesDropped
	topCut := false
	top := &pass{statements: map[string]bool{}}
	for _, reading := range plan.top {
		if !place(top, reading.text, reading.cwd, false) {
			topCut = true
			break
		}
	}
	callsCut := !placeAll(&pass{statements: map[string]bool{}}, callReadings) || callsDropped
	return placements, simplesCut || topCut || callsCut
}

// guestCollect is collect of the guest placement walk (newGuestPlacementPlan,
// guestPlacementPlan.placements); arrivals counts the readings of the pass.
func guestCollect(list []guestPending, listed map[guestKey]int, plain *[]int, dropped *bool, arrivals *int, reading guestPending) []guestPending {
	at := guestKey{reading.text, reading.cwd}
	if index, ok := listed[at]; ok {
		list[index].candidate = list[index].candidate && reading.candidate
		return list
	}
	first := guestReadingFirst(reading.text)
	reading.seq = *arrivals
	(*arrivals)++
	if len(list) >= maxSandboxGuestPlacements {
		*dropped = true
		if !first || len(*plain) == 0 {
			return list
		}
		last := (*plain)[len(*plain)-1]
		*plain = (*plain)[:len(*plain)-1]
		delete(listed, guestKey{list[last].text, list[last].cwd})
		listed[at] = last
		list[last] = reading
		return list
	}
	if !first {
		*plain = append(*plain, len(list))
	}
	listed[at] = len(list)
	return append(list, reading)
}

type guestReadingMemo struct {
	mu     sync.Mutex
	splits []guestSplitEntry
	plans  []guestPlanEntry
	// readings are the guest readings of the hook (analyze), and children
	// their placed children (sandboxGuestPlacedChildren).
	readings []guestAnalysisEntry

	// placed keeps the placed readings of the hook's walks
	// (placedReader).
	placed []*guestPlacedEntry
	// viewEvalsOff keeps no rule results with the placed readings
	// (guestViewEvals): every judgment of them is made afresh. Tests set
	// it for the baseline the kept results are compared with.

	// relative keeps the relative-operand answers of every split of the
	// hook (actionfacts.RelativeOperandMemo).
	relative actionfacts.RelativeOperandMemo
}

type guestSplitEntry struct {
	input   actionfacts.Input
	facts   actionfacts.Facts
	simples []actionfacts.SimpleCommand
}

type guestPlanEntry struct {
	input actionfacts.Input
	facts actionfacts.Facts
	plan  *guestPlacementPlan
}

type guestAnalysisEntry struct {
	input actionfacts.Input
	facts actionfacts.Facts
}

type guestPlacedEntry struct {
	base     actionfacts.Input
	readings map[guestPlacedKey]*guestPlacedReading
}

type guestPlacedReading struct {
	facts actionfacts.Facts
}

type guestPlacedKey struct{ text, cwd string }

const guestReadingMemoEntries = 4

// simpleCommands is actionfacts.SimpleCommands(input, facts).
func (memo *guestReadingMemo) simpleCommands(input actionfacts.Input, facts actionfacts.Facts) []actionfacts.SimpleCommand {
	if memo == nil {
		return actionfacts.SimpleCommands(input, facts)
	}
	key := guestLexicalKey(input)
	memo.mu.Lock()
	for _, entry := range memo.splits {
		if reflect.DeepEqual(entry.input, key) && reflect.DeepEqual(entry.facts, facts) {
			memo.mu.Unlock()
			return slices.Clone(entry.simples)
		}
	}
	memo.mu.Unlock()
	simples := actionfacts.SimpleCommandsWith(input, facts, &memo.relative)
	memo.mu.Lock()
	if len(memo.splits) == guestReadingMemoEntries {
		memo.splits = slices.Delete(memo.splits, 0, 1)
	}
	memo.splits = append(memo.splits, guestSplitEntry{input: key, facts: facts, simples: slices.Clone(simples)})
	memo.mu.Unlock()
	return simples
}

// analyze is actionfacts.Analyze(input). Each dispatch of a hook reads the
// guest reading of its call (sandboxGuestPlacedInput) up to five times, the
// sandbox hook-config guard and the high-write proof read it again, and a
// hook dispatches the same call many times: one sandbox call was analyzed
// about fifty times a hook for the same input (substrate-1 GAP-1028). The
// analysis is lexical and depends on the input alone. Each caller gets the
// facts with every list at its length (clippedFacts), so an append by one
// never writes into the array another holds.
func (memo *guestReadingMemo) analyze(input actionfacts.Input) actionfacts.Facts {
	if memo == nil {
		return actionfacts.Analyze(input)
	}
	memo.mu.Lock()
	for _, entry := range memo.readings {
		if reflect.DeepEqual(entry.input, input) {
			memo.mu.Unlock()
			return clippedFacts(entry.facts)
		}
	}
	if facts, ok := memo.placedReading(input); ok {
		memo.mu.Unlock()
		return clippedFacts(facts)
	}
	memo.mu.Unlock()
	facts := actionfacts.Analyze(input)
	memo.mu.Lock()
	if len(memo.readings) == guestReadingMemoReadings {
		memo.readings = slices.Delete(memo.readings, 0, 1)
	}
	memo.readings = append(memo.readings, guestAnalysisEntry{input: input, facts: facts})
	memo.mu.Unlock()
	return clippedFacts(facts)
}

const guestReadingMemoReadings = 16

// clippedFacts is facts with each of its lists at its length.
func clippedFacts(facts actionfacts.Facts) actionfacts.Facts {
	value := reflect.ValueOf(&facts).Elem()
	for at := range value.NumField() {
		if field := value.Field(at); field.Kind() == reflect.Slice && field.CanSet() && !field.IsNil() {
			field.Set(field.Slice3(0, field.Len(), field.Len()))
		}
	}
	return facts
}

// placedReading is the placed reading kept for input (placedReader), when
// input is a placement of one of the inputs a walk read: no tool arguments,
// and equal to that input but for its command and folder. The caller holds
// memo.mu.
func (memo *guestReadingMemo) placedReading(input actionfacts.Input) (actionfacts.Facts, bool) {
	if len(memo.placed) == 0 || input.Args != nil || input.Argv != nil {
		return actionfacts.Facts{}, false
	}
	key := guestPlacedKey{input.Command, input.CWD}
	base := input
	base.Command, base.CWD = "", ""
	for _, entry := range memo.placed {
		if reading, ok := entry.readings[key]; ok && reflect.DeepEqual(entry.base, base) {
			return reading.facts, true
		}
	}
	return actionfacts.Facts{}, false
}

// guestCandidateMayReadKey reports a candidate reading's text that may read
// an SSH private key's content in some folder, the one thing a reading in a
// candidate folder counts for (sandboxGuestPlacedChildren): a text with a
// quote, an escape, an expansion or a pattern, or one that names a program
// of sshPrivateKeyContentReaders. The analysis takes a command's program
// from a word of its text (its base name, or less an .exe or .cmd suffix),
// so a text of plain words that names none of them has no reader command in
// any folder, and its readings there prove nothing (rel-1-0-10:GAP-2226).
// That rests on how actionfacts names a program: the lowercased base name of
// a literal word, with ASCII lowering only and no Unicode folding, so a name
// the text spells in any case, path or suffix still contains the reader's
// name once lowered, and a lookalike letter names no reader at all
// (TestGAP2226CandidateFilterProgramNames). A change to that naming must
// change this filter with it.
func guestCandidateMayReadKey(text string) bool {
	if strings.ContainsAny(text, "'\"\\$`^%!*?[{") {
		return true
	}
	lower := strings.ToLower(text)
	return slices.ContainsFunc(sshPrivateKeyContentReaders, func(program string) bool { return strings.Contains(lower, program) })
}

// guestLexicalKey is input as the memo's splits and plans compare it: without
// the hook call's wait for walk slots (Input.CredentialWalkBudget). A split
// and a plan are lexical readings of the call (command texts, folders and
// flags) and neither reads the wait, which only the facts' credential walk
// draws on. The rule dispatch carries the hook's wait on its input
// (dispatchTrustedActionOnce) and the lanes judge the call as the hook sent
// it, with none, so since the wait was put on the input (substrate-1
// GAP-1083) the sandbox hook-config guard made again the plan the placed
// children had just made for the same call, its SimpleCommands and Analyze
// passes included: a long copy-mode call took about 10% longer
// (rel-1-0-10:GAP-2239). Every other field still has to match, and the
// analysis cache (analyze) keeps the wait in its key: its facts carry it.
func guestLexicalKey(input actionfacts.Input) actionfacts.Input {
	input.CredentialWalkBudget = nil
	return input
}

// plan is newGuestPlacementPlan(input, facts) over the memo's splits.
func (memo *guestReadingMemo) plan(input actionfacts.Input, facts actionfacts.Facts) *guestPlacementPlan {
	if memo == nil {
		return newGuestPlacementPlan(input, facts, nil, nil)
	}
	key := guestLexicalKey(input)
	memo.mu.Lock()
	for _, entry := range memo.plans {
		if reflect.DeepEqual(entry.input, key) && reflect.DeepEqual(entry.facts, facts) {
			memo.mu.Unlock()
			return entry.plan
		}
	}
	memo.mu.Unlock()
	plan := newGuestPlacementPlan(input, facts, memo.simpleCommands, memo.analyze)
	memo.mu.Lock()
	if len(memo.plans) == guestReadingMemoEntries {
		memo.plans = slices.Delete(memo.plans, 0, 1)
	}
	memo.plans = append(memo.plans, guestPlanEntry{input: key, facts: facts, plan: plan})
	memo.mu.Unlock()
	return plan
}

// guestReadingFirst reports a command text whose reading in another folder
// may reach a different protected path: a word with a dot or a slash
// (../.ssh/id_ed25519, .bashrc, a/b), a ~, an expansion or a pattern, or a
// bare name the laptop protects in a folder it cannot name (authorized_keys,
// a private key id_*, the account and credential files:
// unresolvedFolderWriteNames, unresolvedFolderReadNames; substrate-1
// GAP-0625). A text of plain words (touch f1, ls, cd sub) is read after
// them. The scan allocates nothing.
func guestReadingFirst(text string) bool {
	if strings.ContainsAny(text, "./~$`*?[{\\") {
		return true
	}
	for start := 0; start < len(text); {
		end := start
		for end < len(text) && guestNameByte(text[end]) {
			end++
		}
		if end == start {
			start++
			continue
		}
		word := text[start:end]
		if strings.HasPrefix(word, "id_") || slices.Contains(unresolvedFolderWriteNames, word) ||
			slices.Contains(unresolvedFolderReadNames, word) {
			return true
		}
		start = end
	}
	return false
}

// guestKeepFolder keeps dir, a clean absolute folder, in list, the walks'
// list of at most maxSandboxGuestCandidateDirs folders
// (newGuestPlacementPlan): it is added once while there is room; past the
// bound a folder that may hold protected files (first, guestDirFirst) takes
// the place of the last plain one kept, never the first folder. A full list
// keeps no plain folder, listed or not, so it is not searched for one:
// guestKnownFolders offers every cd target of an 8 KB call to a full list
// (rel-1-0-10:GAP-2226). The string walks and guestKnownFolders' folder ids
// keep by this one rule.
func guestKeepFolder[F comparable](list []F, dir F, first func(F) bool) []F {
	if len(list) >= maxSandboxGuestCandidateDirs && !first(dir) || slices.Contains(list, dir) {
		return list
	}
	if len(list) < maxSandboxGuestCandidateDirs {
		return append(list, dir)
	}
	for at := len(list) - 1; at > 0; at-- {
		if !first(list[at]) {
			list[at] = dir
			return list
		}
	}
	return list
}

// guestDirFirst reports a folder kept before plain ones past the guest
// placement's folder bound: the home, or a folder whose name starts with a
// dot (~/.ssh, ~/.aws, ~/.defenseclaw, a project's .git or .claude).
func guestDirFirst(dir, home string) bool {

	if len(dir) <= len(home) && dir == path.Clean(home) {
		return true
	}
	return strings.HasPrefix(path.Base(dir), ".")
}

// guestNameByte reports a byte of a bare file name: a letter, a digit, _
// or -.
func guestNameByte(c byte) bool {
	return c == '_' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// guestPlacementSkips reports a simple command the guest placement does not
// read: one with no complete view, an opaque assignment, literal output, or
// a guessed login.
func guestPlacementSkips(simple actionfacts.SimpleCommand) bool {
	return simple.EvaluationFailure != "" || simple.OpaqueValueAssignment || simple.LiteralOutputOnly || simple.LoginGuess
}

// guestCallRunsUnreadCommand reports, lexically, a script with a command the
// statement split cannot read and that may change the folder: a program word
// that is not static ($CMD), or one of cmdRedefiningCommands (eval, source,
// ., trap, alias, ...) or mapfile and readarray (-C runs a string), also
// behind builtin, command or exec (the sandbox hook-config guard,
// substrate-1 GAP-0500). A script that does not parse counts, and so does a
// wrapper with options.
func guestCallRunsUnreadCommand(command, home string) bool {
	file, err := shellparse.ParseBashRawErr(command)
	if err != nil {
		return true
	}
	return guestNodeRunsUnreadCommand(file, home)
}

// guestNodeRunsUnreadCommand is guestCallRunsUnreadCommand over a parsed
// node.
func guestNodeRunsUnreadCommand(root syntax.Node, home string) bool {
	found := false
	syntax.Walk(root, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && !found {
			found = guestCallUnread(call, home)
		}
		return !found
	})
	return found
}

// guestCallUnread reports one simple command the statement split cannot read
// (guestCallRunsUnreadCommand), not counting the commands nested in its
// words.
func guestCallUnread(call *syntax.CallExpr, home string) bool {
	for index, word := range call.Args {
		program, static := hookpaths.StaticWord(word, home)
		if !static || cmdRedefiningCommands[program] || program == "mapfile" || program == "readarray" {
			return true
		}

		if (program != "builtin" && program != "command" && program != "exec") || index == len(call.Args)-1 {
			return false
		}
		if next, known := hookpaths.StaticWord(call.Args[index+1], home); known && strings.HasPrefix(next, "-") {
			return true
		}
	}
	return false
}

type guestShellReadings struct {
	texts   map[string][]int
	lists   [][]int32
	folders *guestFolderTree
}

// has reports the reading of text in folder dir.
func (readings *guestShellReadings) has(text, dir string) bool {
	if readings == nil {
		return false
	}
	lists := readings.texts[text]
	if len(lists) == 0 {
		return false
	}
	id, ok := readings.folders.lookup(dir)
	if !ok {
		return false
	}
	for _, at := range lists {
		if slices.Contains(readings.lists[at], id) {
			return true
		}
	}
	return false
}

// add notes text read in each folder of in, a list the walk never changes.
func (readings *guestShellReadings) add(text string, in []int32) {
	at := len(readings.lists) - 1
	if at < 0 || len(readings.lists[at]) != len(in) || &readings.lists[at][0] != &in[0] {
		readings.lists = append(readings.lists, in)
		at++
	}
	if kept := readings.texts[text]; len(kept) == 0 || kept[len(kept)-1] != at {
		readings.texts[text] = append(kept, at)
	}
}

type guestFolderTree struct {
	nodes  []guestFolderNode
	hashes []uint64 // each folder's hash, the walk's while it makes folders
	byHash map[uint64]int32
	more   map[uint64][]int32 // the folders whose hash an earlier one has
}

type guestFolderNode struct {
	parent int32
	name   string
}

const guestFolderHashOffset uint64 = 14695981039346656037

const guestFolderHashPrime uint64 = 1099511628211

func newGuestFolderTree() *guestFolderTree {
	return newGuestFolderTreeSized(1)
}

// newGuestFolderTreeSized is a tree made at the size of about size
// folders: one that grew from nothing to guestKnownFolders' 140,000 made
// each of its arrays and its map several times over.
func newGuestFolderTreeSized(size int) *guestFolderTree {
	root := guestFolderHashOffset
	root = (root ^ '/') * guestFolderHashPrime
	size = max(size, 1)
	tree := &guestFolderTree{
		nodes:  make([]guestFolderNode, 1, size),
		hashes: make([]uint64, 1, size),
		byHash: make(map[uint64]int32, size),
	}
	tree.nodes[0] = guestFolderNode{parent: -1}
	tree.hashes[0] = root
	tree.byHash[root] = 0
	return tree
}

// child is the folder name in folder parent: the parent's string, a slash
// unless the parent is /, and name. A folder of the same parent and name has
// the same string and so the same hash, so it is found under that hash. A
// folder it makes holds a copy of name when keep is set.
func (tree *guestFolderTree) child(parent int32, name string, keep bool) int32 {
	hash := tree.hashes[parent]
	if parent != 0 {
		hash = (hash ^ '/') * guestFolderHashPrime
	}
	for at := 0; at < len(name); at++ {
		hash = (hash ^ uint64(name[at])) * guestFolderHashPrime
	}
	first, taken := tree.byHash[hash]
	if taken {
		if node := tree.nodes[first]; node.parent == parent && node.name == name {
			return first
		}
		for _, id := range tree.more[hash] {
			if node := tree.nodes[id]; node.parent == parent && node.name == name {
				return id
			}
		}
	}
	if keep {
		name = strings.Clone(name)
	}
	id := int32(len(tree.nodes))
	tree.nodes = append(tree.nodes, guestFolderNode{parent: parent, name: name})
	tree.hashes = append(tree.hashes, hash)
	if !taken {
		tree.byHash[hash] = id
	} else {
		if tree.more == nil {
			tree.more = map[uint64][]int32{}
		}
		tree.more[hash] = append(tree.more[hash], id)
	}
	return id
}

// folder is the id of dir, a clean absolute folder. A name it makes is
// copied, so the tree never holds dir.
func (tree *guestFolderTree) folder(dir string) int32 {
	id := int32(0)
	for rest := dir[1:]; rest != ""; {
		name, after, _ := strings.Cut(rest, "/")
		id = tree.child(id, name, true)
		rest = after
	}
	return id
}

// path is the string of folder id.
func (tree *guestFolderTree) path(id int32) string {
	if id == 0 {
		return "/"
	}
	size := 0
	for at := id; at != 0; at = tree.nodes[at].parent {
		size += 1 + len(tree.nodes[at].name)
	}
	out := make([]byte, size)
	for at := id; at != 0; at = tree.nodes[at].parent {
		name := tree.nodes[at].name
		size -= len(name)
		copy(out[size:], name)
		size--
		out[size] = '/'
	}
	return string(out)
}
