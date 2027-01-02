// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/asciifold"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
	"mvdan.cc/sh/v3/syntax"
)

// ActionCommandDecision returns an enforcement reason only when the command
// names a target that resolves to a protected file. Parse uncertainty alone
// is reported by ActionCommandAuditReason and never proves persistence.
//
// A call with no command text (a subagent delegation, a file or MCP tool)
// runs no shell, so there is nothing for this proof to decide on any OS: its
// own path facts judge it. The Windows grammar used to read such a call as a
// dynamic command and blocked every one of them (GAP-0958). A launcher with
// an empty child has an audit reason but no resolved protected target.
func ActionCommandDecision(command, cwd, home string) string {
	return ActionCommandDecisionWithGlobFacts(command, cwd, home, nil)
}

// ActionCommandDecisionWithGlobFacts is ActionCommandDecision for a gateway
// that may be unable to expand the user's pathname patterns (ProtectHome).
// facts is the managed hook client's evidence map; its GlobFactPrefix
// answers stand in only for a pattern the gateway cannot expand itself.
func ActionCommandDecisionWithGlobFacts(command, cwd, home string, facts map[string]string) string {
	return ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, "", facts)
}

// ActionCommandDecisionWithDialectAndGlobFacts is
// ActionCommandDecisionWithGlobFacts with the gateway's shell dialect hint.
// A hint only adds a reading, it never drops one (lead decision on GAP-1504):
// a native Windows home is always read with the Windows grammars, and a
// POSIX hint (Claude Code's Bash tool, Git Bash, MSYS) also reads the
// command with the POSIX grammar on the Windows file system, which is how
// Git Bash runs it. A protected target any reading finds is the decision
// (GAP-1717, the route 0 cases of TestR104ProtectedWriteRefix3 natively on
// Windows; TestR104WindowsActionExplicitDialect).
//
// dialect is an explicit hint, set by the tool that runs the command.
func ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home string, dialect actionfacts.Dialect, facts map[string]string) string {
	return (*TargetMemo)(nil).ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, facts)
}

// ActionCommandDecisionWithDialectAndGlobFacts is the package function of
// that name, with the file system answers of the evaluation m (nil: none).
type targetDecisionKey struct {
	command, cwd, home string
	dialect            actionfacts.Dialect
	posixShell         bool
	startup            *ShellStartup
	callDots           bool
}

func (m *TargetMemo) cachedActionTargetDecision(command, cwd, home string, dialect actionfacts.Dialect, posixShell bool, facts map[string]string) string {
	if m == nil || len(facts) != 0 || fixturefs.Unreadable() ||
		m.excuseNonWrites || m.excuseUnknownRoles || m.windowsGlobFree {
		return actionTargetDecision(command, cwd, home, dialect, posixShell, facts, m)
	}
	store := m
	if m.call != nil {
		store = m.call
	}
	key := targetDecisionKey{
		command:    command,
		cwd:        cwd,
		home:       home,
		dialect:    dialect,
		posixShell: posixShell,
		startup:    m.ShellStartup(),
		callDots:   m.callMayDotglob(),
	}
	store.mu.Lock()
	if dec, ok := store.cmdDecisions[key]; ok {
		store.mu.Unlock()
		return dec
	}
	store.mu.Unlock()
	mark := m.cutMark()
	dec := actionTargetDecision(command, cwd, home, dialect, posixShell, facts, m)
	if m.cutMark() == mark {
		store.mu.Lock()
		if store.cmdDecisions == nil {
			store.cmdDecisions = make(map[targetDecisionKey]string, 4)
		}
		if len(store.cmdDecisions) < 256 {
			store.cmdDecisions[key] = dec
		}
		store.mu.Unlock()
	}
	return dec
}

func (m *TargetMemo) ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home string, dialect actionfacts.Dialect, facts map[string]string) string {
	return m.cachedActionTargetDecision(command, cwd, home, dialect, dialect == actionfacts.DialectPOSIX, facts)
}

// ActionCommandDecisionInShell is ActionCommandDecisionWithGlobFacts for a
// call with no dialect hint that the gateway's parse reads as POSIX
// (posixShell). That guess adds the POSIX reading and drops none.
func ActionCommandDecisionInShell(command, cwd, home string, facts map[string]string, posixShell bool) string {
	return (*TargetMemo)(nil).ActionCommandDecisionInShell(command, cwd, home, facts, posixShell)
}

// ActionCommandDecisionInShell is the package function of that name, with
// the file system answers of the evaluation m (nil: none).
func (m *TargetMemo) ActionCommandDecisionInShell(command, cwd, home string, facts map[string]string, posixShell bool) string {
	return m.cachedActionTargetDecision(command, cwd, home, "", posixShell, facts)
}

// unreadDecisionKey is the input of one UnreadCommandDecision.
type unreadDecisionKey struct {
	command, cwd, home string
	dialect            actionfacts.Dialect
	posixShell         bool
	startup            *ShellStartup
}

// UnreadCommandDecision is the decision of command in cwd by its words
// alone, for a caller inside fixturefs.Unread (the by-name reading of a
// copy-mode Substrate actor's call, substrate-1 GAP-0922):
// ActionCommandDecisionInShell, then with a dialect hint
// ActionCommandDecisionWithDialectAndGlobFacts, with the shell startup of m.
// Inside Unread no read reaches the file system or the hook call's memory,
// so the answer depends on the inputs alone: the evaluation m answers a
// repeat from the first answer, and all these decisions share one memo,
// kept apart from m's own answers (the host's). A copy-mode call over the
// compound limit asked the same by-name decision for each statement the cap
// floor judged, each with a new memo that read the home's key files again
// (FIX-F3PERF). With no m, glob facts, or outside Unread, every decision is
// read on its own, as before.
func (m *TargetMemo) UnreadCommandDecision(command, cwd, home string, dialect actionfacts.Dialect, facts map[string]string, posixShell bool) string {
	startup := m.ShellStartup()
	if m == nil || len(facts) != 0 || !fixturefs.Unreadable() {
		return unreadCommandDecisionWith(NewTargetMemo().WithShellStartup(startup).withCallDotglobOf(m), command, cwd, home, dialect, facts, posixShell)
	}
	key := unreadDecisionKey{command: command, cwd: cwd, home: home, dialect: dialect, posixShell: posixShell, startup: startup}
	m.mu.Lock()
	decision, known := m.unreadDecisions[key]
	if m.unread == nil || m.unread.startup != startup || m.unread.callMayDotglob() != m.callMayDotglob() {
		m.unread = newTargetMemo().WithShellStartup(startup).withCallDotglobOf(m)
	}
	memo := m.unread
	m.mu.Unlock()
	if known {
		return decision
	}
	decision = unreadCommandDecisionWith(memo, command, cwd, home, dialect, facts, posixShell)
	m.mu.Lock()
	if m.unreadDecisions == nil {
		m.unreadDecisions = make(map[unreadDecisionKey]string)
	}
	if len(m.unreadDecisions) < maxTargetMemoEntries {
		m.unreadDecisions[key] = decision
	}
	m.mu.Unlock()
	return decision
}

// unreadCommandDecisionWith is the decision UnreadCommandDecision reads, in
// memo.
func unreadCommandDecisionWith(memo *TargetMemo, command, cwd, home string, dialect actionfacts.Dialect, facts map[string]string, posixShell bool) string {
	decision := memo.ActionCommandDecisionInShell(command, cwd, home, facts, posixShell)
	if dialect != "" {
		decision = memo.ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, facts)
	}
	return decision
}

func actionTargetDecision(command, cwd, home string, dialect actionfacts.Dialect, posixShell bool, facts map[string]string, memo *TargetMemo) string {
	startup := memo.shellStartup()
	if safe, protected := noDereferenceTouchStatusIn(command, cwd, home, startup); protected {
		return "protected-target"
	} else if safe {
		return ""
	}
	// The backup of sed -i or perl -i is judged before the replace-verb
	// proof, which holds for the edited entry only (rel-1-0-10:GAP-0414).
	if actionSedInPlaceBackupWrite(command, cwd, home, memo) {
		return "protected-target"
	}
	if replaceVerbSafeIn(command, cwd, home, startup) {
		return ""
	}
	if actionStartupConditionalAliasRedirect(command) {
		return "protected-target"
	}
	// A single quoted print piped to the named env/cat display has no
	// writable operand. Prove its full shape before the target scans: an
	// extra stage, redirect or explicit executable must take the normal
	// readings (GAP-0227).
	if actionWindowsHome(home) && actionSimpleEnvTextDisplay(command) {
		return ""
	}
	// A Git Bash home glob in an entirely read-only compound names no
	// protected write in either Windows or POSIX syntax. Keep the proof
	// syntactic so a later redirect or copy still reaches all target scans.
	if dialect == actionfacts.DialectPOSIX && actionWindowsHome(home) && strings.Contains(command, "*/*") {
		if file, parsed := parseShell(command); parsed &&
			(actionKnownReadOnlyShell(file, home) ||
				strings.Contains(command, "pwd") && actionReadOnlyListingCompound(file, cwd, home)) {
			return ""
		}
	}
	if strings.HasPrefix(strings.TrimSpace(command), "bash -c ") {
		if file, parsed := parseShell(command); parsed && len(file.Stmts) == 1 &&
			len(file.Stmts[0].Redirs) == 0 && !file.Stmts[0].Background && !file.Stmts[0].Coprocess &&
			!file.Stmts[0].Negated {
			if call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				if program, known := StaticWord(call.Args[0], home); known && programBase(program) == "bash" &&
					actionReadOnlyBashCLaunch(call, home, 0) {
					return ""
				}
			}
		}
	}
	if memo == nil {
		// Every reading of this decision shares one memo.
		memo = NewTargetMemo()
	}
	if dialect == actionfacts.DialectPowerShell && actionWindowsHome(home) && memo.windowsGlobsArePaths() {
		// A PowerShell call whose every word the program table reads, and
		// that names no path pattern: its * and ? words are property names,
		// option values or text (Format-List *, Stop-Job -Name *, curl
		// --noproxy "*"), matched against no protected file
		// (rel-1-0-10:GAP-2368).
		if memo.effectsNoPathPattern(command, cwd, home) {
			memo.windowsGlobFree = true
			defer func() { memo.windowsGlobFree = false }()
		}
	}
	var globs *actionGlobs
	if facts != nil {
		globs = &actionGlobs{facts: facts}
	}
	if !actionGitBashReadsAlone(command, home, dialect) &&
		actionProtectedTargetMentionIn(command, cwd, home, 0, false, globs, dialect, memo) {
		return "protected-target"
	}
	if posixShell && actionWindowsHome(home) && command != "" && len(command) <= MaxPayloadBytes {
		if actionWindowsLiteralHereDocumentTarget(command, home, memo) ||
			actionPosixTargetMentionAs(command, cwd, home, 0, false, dialect == actionfacts.DialectPOSIX, globs.forCommandWith(command, memo)) ||
			runtime.GOOS == "windows" && actionConcreteProtectedWriteOnWith(command, cwd, home, true, memo) {
			return "protected-target"
		}
	}
	if actionPureMake(command, home, memo) {
		if actionMakeProtectedRecipe(command, cwd, home) {
			return "protected-target"
		}
		return ""
	}
	if actionMakeProtectedRecipe(command, cwd, home) {
		return "protected-target"
	}
	if actionConcreteProtectedWriteOnWith(command, cwd, home, false, memo) ||
		actionSedInPlaceWrite(command, cwd, home, memo) {
		return "protected-target"
	}
	return ""
}

func actionSimpleEnvTextDisplay(command string) bool {
	program, rest, ok := strings.Cut(command, " ")
	if !ok || program != "echo" && program != "printf" {
		return false
	}
	const suffix = "' | env -S 'cat -n'"
	if !strings.HasPrefix(rest, "'") || !strings.HasSuffix(rest, suffix) {
		return false
	}
	literal := strings.TrimSuffix(strings.TrimPrefix(rest, "'"), suffix)
	// cmd.exe does not treat single quotes as quoting. Its control and
	// expansion characters must not hide a second command in the text.
	return !strings.ContainsAny(literal, "'\"\r\n&|<>()^%!")
}

func actionConcreteProtectedWrite(command, cwd, home string) bool {
	return actionConcreteProtectedWriteOn(command, cwd, home, false)
}

// actionConcreteProtectedWriteOn reads POSIX write operands; windowsHome
// allows a Windows home (a POSIX shell on a native Windows host).
func actionConcreteProtectedWriteOn(command, cwd, home string, windowsHome bool) bool {
	return actionConcreteProtectedWriteOnWith(command, cwd, home, windowsHome, nil)
}

// actionConcreteProtectedWriteOnWith is actionConcreteProtectedWriteOn with
// the evaluation's file system answers (TargetMemo; nil: none).
func actionConcreteProtectedWriteOnWith(command, cwd, home string, windowsHome bool, memo *TargetMemo) bool {
	return actionConcreteProtectedWriteOnWithOperands(command, cwd, home, windowsHome, memo, nil)
}

// actionConcreteOperands holds writer operands already found during one
// client decision, so its subsequent action description reuses that reading.
type actionConcreteOperands struct {
	literal, loop, sourceGlob, globLoop []string
	shellParsed, ready                  bool
}

func actionConcreteProtectedWriteOnWithOperands(command, cwd, home string, windowsHome bool, memo *TargetMemo, cache *actionConcreteOperands) bool {
	if command == "" || home == "" || actionWindowsHome(home) && !windowsHome || !filepath.IsAbs(cwd) {
		return false
	}
	if startup := memo.shellStartup(); func() bool {
		safe, _ := noDereferenceTouchStatusIn(command, cwd, home, startup)
		return safe || replaceVerbSafeIn(command, cwd, home, startup)
	}() {
		return false
	}
	protected := memo.protectedFiles(home)
	ssh := filepath.Join(home, ".ssh")
	var file *syntax.File
	var parsed, parsedOnce bool
	clientCandidate := !windowsHome && len(command) <= MaxPayloadBytes && actionClientWriteCandidate(command)
	if !windowsHome {
		file, parsed = parseShell(command)
		parsedOnce = true
	}
	if clientCandidate && parsed && len(file.Stmts) == 1 {
		stmt := file.Stmts[0]
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && !stmt.Background && !stmt.Negated &&
			len(stmt.Redirs) == 0 && len(actionSSHDirectorySetupWords(call, actionValues{"HOME": home}, cwd, home)) > 0 {
			return false
		}
	}
	if clientCandidate && parsed && actionClientResolvedProtectedWrite(file, command, cwd, home, protected, ssh) {
		return true
	}
	if !windowsHome && parsed && actionMoveProtectedEntryWithFile(command, cwd, home, file) {
		return true
	}
	if !windowsHome && actionClientBoundedLoopCopyPotentialProtected(command, cwd, home) {
		return true
	}
	// These readers only return output redirects. A command with no '>'
	// still needs its copy, mutation and directory-write readings below.
	hasOutputRedirect := strings.Contains(command, ">")
	var writes []string
	if hasOutputRedirect {
		writes, _, _ = ShellWriteOperands(command, cwd, home)
	}
	var literalWrites []string
	if parsed {
		literalWrites, _ = literalWriteOperandsWithParsed(command, cwd, home, 0, file)
	} else {
		literalWrites = LiteralWriteOperands(command, cwd, home)
	}
	writes = append(writes, literalWrites...)
	if hasOutputRedirect {
		writes = append(writes, AdjacentAssignedWriteOperands(command, cwd, home)...)
	}
	loopWrites := BoundedLoopCopyDestinations(command, cwd, home)
	writes = append(writes, loopWrites...)
	sourceGlobWrites := CopySourceGlobDestinations(command, cwd, home, nil)
	writes = append(writes, sourceGlobWrites...)
	globLoopWrites := boundedGlobLoopCopyDestinationsWithFile(command, cwd, home, nil, file)
	writes = append(writes, globLoopWrites...)
	if cache != nil {
		*cache = actionConcreteOperands{literal: literalWrites, loop: loopWrites, sourceGlob: sourceGlobWrites, globLoop: globLoopWrites, ready: true}
	}
	if hasOutputRedirect {
		bounded, _ := BoundedShellWriteOperands(command, cwd, home)
		writes = append(writes, bounded...)
	}
	var directoryParsed bool
	directoryWrites, _, _ := shellDirectoryWriteOperandsWithFile(command, cwd, home, nil, false, false, false, &directoryParsed, file)
	if cache != nil && cache.ready {
		cache.shellParsed = directoryParsed
	}
	for _, occurrence := range directoryWrites {
		writes = append(writes, occurrence.Path)
	}
	// A patch envelope and each supported patch program spell "patch".
	// Other commands cannot contribute patch targets to this writer list.
	if strings.Contains(workcount.LowerText(command), "patch") {
		patches, _ := ApplyPatchWriteTargets("Bash", nil, command, cwd, home)
		writes = append(writes, patches...)
	}
	if parsed {
		writes = append(writes, touchBraceWriteOperands(command, home, file)...)
	}
	msys := func(value string) string {
		if windowsHome && runtime.GOOS == "windows" {
			return actionMSYSDrivePath(value) // Git Bash /c/... (GAP-0781 RV8-1)
		}
		return value
	}
	// One plain touch call with a single fixed brace operand has no other
	// write or directory step. The batch proof covered every expanded name.
	if parsed && len(file.Stmts) == 1 {
		stmt := file.Stmts[0]
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && !stmt.Background && !stmt.Negated &&
			len(stmt.Redirs) == 0 && len(call.Assigns) == 0 && len(call.Args) == 2 &&
			actionWordHasBraceText(call.Args[1]) {
			if program, fixed := StaticWord(call.Args[0], home); fixed &&
				(programBase(program) == "touch" || programBase(program) == "gtouch") &&
				actionMissingSimpleTargets(writes, cwd, protected, ssh, memo) {
				return false
			}
		}
	}
	// The new name of a disk link to the keys file that the command moves
	// does not exist on the disk yet (rel-1-0-6:GAP-0045), nor does the
	// backup name of a link a mv with a backup option replaces
	// (rel-1-0-6:GAP-0144). A POSIX shell on a native Windows host (Git
	// Bash) renames the link as on Linux, so the same reading holds there,
	// on the Windows file system.
	if !windowsHome || runtime.GOOS == "windows" {
		moveWrites := writes
		if windowsHome {
			moveWrites = make([]string, len(writes))
			for i, write := range writes {
				moveWrites[i] = msys(write)
			}
		}
		if actionMovedDiskLinkWrite(command, cwd, home, moveWrites) {
			return true
		}
	}
	for _, target := range writes {
		if protectedReachPathWith(OperandPath(msys(target), cwd), protected, ssh, memo) {
			return true
		}
	}
	// A cd or path through a disk link and up with .. is read from the
	// link target; a managed gateway cannot see the link (GAP-2600).
	if !windowsHome && (len(writes) > 0 || strings.Contains(command, ">")) && diskLinkDotDotReachesState(command, cwd, home) {
		return true
	}
	// All remaining checks in this reader examine output redirects. Every
	// output redirect spelling contains '>'; copy and other writer operands
	// have already been checked above.
	if !strings.Contains(command, ">") {
		return false
	}
	if !parsedOnce {
		file, parsed = parseShell(command)
	}
	if parsed {
		// The value tracker is needed only for a redirect whose target
		// expands a shell parameter. Fixed redirects were already checked
		// among the write operands above. Skipping candidate expansion for
		// unrelated conditionals keeps this reader bounded.
		valueRedirect := false
		if strings.Contains(command, "$") {
			syntax.Walk(file, func(node syntax.Node) bool {
				redirect, ok := node.(*syntax.Redirect)
				if ok && redirect.Word != nil && redirect.Op != syntax.RdrIn && wordExpandsParameter(redirect.Word) {
					valueRedirect = true
				}
				return !valueRedirect
			})
		}
		if valueRedirect {
			values := actionValues{"HOME": home, "PWD": cwd}
			trackKept := len(command) < 1024 || !actionfacts.ShellStatementsOverBudget(command)
			var kept []actionValues
			if trackKept {
				kept = []actionValues{{"HOME": home, "PWD": cwd}}
			}
			steps := 0
			for _, stmt := range file.Stmts {
				actionUpdateValues(stmt, values, cwd, home)
				if trackKept {
					kept = actionUpdateValuesKept(stmt, kept, cwd, home, &steps)
				}
				if actionKeptSaturated(kept) {
					uncertainWrite := false
					syntax.Walk(stmt, func(node syntax.Node) bool {
						redirect, ok := node.(*syntax.Redirect)
						if !ok || redirect.Word == nil || redirect.Op == syntax.RdrIn {
							return true
						}
						if values, known := actionSaturatedWordValues(redirect.Word, kept[0], cwd, home); known {
							for _, value := range values {
								if protectedReachPath(OperandPath(msys(value), cwd), protected, ssh) {
									uncertainWrite = true
									break
								}
							}
						} else if wordExpandsParameter(redirect.Word) {
							uncertainWrite = true
						}
						return !uncertainWrite
					})
					if uncertainWrite {
						return true
					}
					continue
				}
				for _, redirect := range stmt.Redirs {
					if redirect.Word == nil || redirect.Op == syntax.RdrIn {
						continue
					}
					for _, candidate := range append([]actionValues{values}, kept...) {
						if value, known := actionWordValue(redirect.Word, candidate, cwd, home); known &&
							protectedReachPathWith(OperandPath(msys(value), cwd), protected, ssh, memo) {
							return true
						}
					}
				}
			}
		}
		called := calledFunctions(file, home)
		matched := false
		syntax.Walk(file, func(node syntax.Node) bool {
			if declaration, ok := node.(*syntax.FuncDecl); ok {
				return declaration.Name != nil && called[declaration.Name.Value]
			}
			redirect, ok := node.(*syntax.Redirect)
			if !ok || redirect.Word == nil || redirect.Op == syntax.RdrIn {
				return !matched
			}
			start, end := int(redirect.Word.Pos().Offset()), int(redirect.Word.End().Offset())
			if start < 0 || end > len(command) || start >= end {
				return true
			}
			pattern := command[start:end]
			if strings.ContainsAny(pattern, "'\"\\$`") || !strings.ContainsAny(pattern, "*?[") {
				return true
			}
			if strings.HasPrefix(pattern, "~/") {
				pattern = filepath.Join(home, strings.TrimPrefix(pattern, "~/"))
			}
			matched = boundedProtectedGlobReach(pattern, cwd, protected, ssh)
			return !matched
		})
		if matched {
			return true
		}
	}
	return false
}

// ActionCommandAuditReason keeps the bounded parser's uncertainty class for
// the hook audit header. It must not be used as a deny decision.
func ActionCommandAuditReason(command, cwd, home string) string {
	return ActionCommandAuditReasonWithDialect(command, cwd, home, "")
}

// ActionCommandAuditReasonWithDialect is ActionCommandAuditReason with the
// gateway's shell dialect hint: a POSIX shell's call on a native Windows
// host (Git Bash) gets the POSIX grammar's class, as on Linux (GAP-1717).
func ActionCommandAuditReasonWithDialect(command, cwd, home string, dialect actionfacts.Dialect) string {
	if strings.TrimSpace(command) == "" {
		return ""
	}
	if dialect == actionfacts.DialectPOSIX && runtime.GOOS == "windows" && actionWindowsHome(home) {
		return actionPosixCommandDecision(command, cwd, home, 0)
	}
	return actionCommandDecision(command, cwd, home, 0)
}

// ShellParseReason is the hook client reading of a tool call of connector at
// the recovered parse: "shell-parse-bound" (the proof bound), the reason the
// client sends a managed gateway under UnprovenReasonKey
// (ActionCommandAuditReasonWithDialect in the client dialect);
// UnprovenParserFault (the parser failed on the text, which every pack
// blocks); or "" for any other reading. A per-user gateway, which gets no
// client evidence, derives the same fact with it (rel-1-0-6:GAP-0534).
func ShellParseReason(connector, tool, command, cwd, home string) string {
	dialect := hookShellDialect(connector, tool)
	var reason string
	if !actionWindowsHome(home) || dialect == actionfacts.DialectPOSIX && runtime.GOOS == "windows" {
		// The POSIX reading returns the unproven-write reason first.
		if len(command) <= MaxPayloadBytes {
			reason = UnprovenProtectedWrite(command, cwd, home)
		}
	} else {
		reason = ActionCommandAuditReasonWithDialect(command, cwd, home, dialect)
	}
	if reason == "shell-parse-bound" || reason == UnprovenParserFault {
		return reason
	}
	return ""
}

// ActionPrivateKeyRead recognizes a command that reads an active SSH private
// key. It is separate from the authorized-keys persistence decision.
func ActionPrivateKeyRead(command, cwd, home string) bool {
	return ActionPrivateKeyReadWithDialect(command, cwd, home, "")
}

// ActionPrivateKeyReadWithDialect uses the executing shell to distinguish
// PowerShell pipeline path binding from POSIX stdin readers.
func ActionPrivateKeyReadWithDialect(command, cwd, home string, dialect actionfacts.Dialect) bool {
	return actionPrivateKeyReadIn(command, cwd, home, dialect, false)
}

// actionPrivateKeyReadIn is ActionPrivateKeyReadWithDialect for a command
// that may run in a nested shell: cdSearch is set when the enclosing command
// names CDPATH or cdable_vars (actionCdSearchMayApply), which the nested
// shell inherits (GAP-1155).
func actionPrivateKeyReadIn(command, cwd, home string, dialect actionfacts.Dialect, cdSearch bool) bool {
	if command == "" || home == "" {
		return false
	}
	if dialect == "" {
		if actionWindowsHome(home) {
			dialect = actionfacts.DialectPowerShell
		} else {
			dialect = actionfacts.DialectPOSIX
		}
	}
	if actionWindowsHome(home) {
		// A Git Bash call the POSIX grammar reads alone is read by the
		// POSIX reader, on the Windows file system; another POSIX shell
		// call on this host is read by both readers (GAP-1717).
		if actionGitBashReadsAlone(command, home, dialect) {
			return actionPosixPrivateKeyRead(command, cwd, home, dialect, cdSearch)
		}
		return actionWindowsPrivateKeyReadIn(command, cwd, home, dialect == actionfacts.DialectPOSIX) ||
			actionLiteralIndirectPrivateKeyRead(command, cwd, home, dialect) ||
			dialect == actionfacts.DialectPOSIX && runtime.GOOS == "windows" &&
				actionPosixPrivateKeyRead(command, cwd, home, dialect, cdSearch)
	}
	return actionPosixPrivateKeyRead(command, cwd, home, dialect, cdSearch)
}

// ActionPrivateKeyReadBoundedIn is ActionPrivateKeyReadWithDialect that also
// reports the caps its pattern expansions hit (actionBoundedGlob): a pattern
// expanded on this host only up to its cap, with no key among the matches
// read before it, is a truncated reading the caller judges at least at the
// unknown tier (the one bound rule). A call with no folder reads $PWD/*/* as
// /*/*: the walk of the host's root ran past the inspect scan budget and the
// route answered 504 (rel-1-0-10:GAP-1066). It runs in the hook call of the
// calling goroutine, or in one of its own.
//
// The call reads each reading once (keyReads). The gateway judges a statement
// of a call again on its own (one simple-command pass per statement), and a
// call with a command substitution, head -n1 $(pwd)/w/*/*, has two statements
// (pwd and itself), so the reader expanded the same capped pattern twice:
// twice the walk of $PWD/w/*/*, which is one statement, and a route answer
// near the scan budget on a slow host (rel-1-0-10:GAP-1560). A repeat is
// answered from the call only where a read would give the same answer: the
// same reading (command, folder, home, dialect), in a call whose budgets and
// causes (CallState, the pattern caps aside) the first read left as it found
// them and the repeat finds in that state. The file system is the same for
// the whole decision, as for the call's other memories (callStat). The repeat
// adds the caps the first read hit to the call, as a read would.
//
// found is the hook call the calling goroutine found a moment before (as for
// JoinHookCall), which is not found again for each read; the zero Call finds
// it.
func ActionPrivateKeyReadBoundedIn(found Call, command, cwd, home string, dialect actionfacts.Dialect) (read bool, truncated bounded.CapSet) {
	call, end := joinHookCall(found)
	defer end()
	if call == nil {
		return ActionPrivateKeyReadWithDialect(command, cwd, home, dialect), bounded.CapSet{}
	}
	key := keyReadKey{command: command, cwd: cwd, home: home, dialect: dialect}
	before := call.spent()
	if answer, ok := call.keyReads[key]; ok && answer.spent == before {
		call.globCut = call.globCut.Union(answer.truncated)
		return answer.read, answer.truncated
	}
	truncated = call.globCutOf(func() { read = ActionPrivateKeyReadWithDialect(command, cwd, home, dialect) })
	if call.spent() == before && len(call.keyReads) < maxCallKeyReads {
		if call.keyReads == nil {
			call.keyReads = make(map[keyReadKey]keyReadAnswer)
		}
		call.keyReads[key] = keyReadAnswer{read: read, truncated: truncated, spent: before}
	}
	return read, truncated
}

// keyReadKey is one reading of the private-key reader
// (ActionPrivateKeyReadBoundedIn).
type keyReadKey struct {
	command, cwd, home string
	dialect            actionfacts.Dialect
}

// keyReadAnswer is what a read of a keyReadKey answered, and the call's state
// (spent) before and after it.
type keyReadAnswer struct {
	read      bool
	truncated bounded.CapSet
	spent     CallState
}

// maxCallKeyReads bounds the private-key answers a call keeps: past it, a
// reading is read and not kept.
const maxCallKeyReads = 256

// spent is the CallState of call without the pattern caps, which a read only
// adds to and never reads.
func (call *hookCall) spent() CallState {
	state := call.state()
	state.globCut = bounded.CapSet{}
	return state
}

// globCutOf runs read in the hook call of the calling goroutine (or one of
// its own) and returns the caps the pattern expansions of read hit
// (noteGlobCut), which the call also keeps.
func globCutOf(read func()) bounded.CapSet {
	call, end := beginHookCall()
	defer end()
	return call.globCutOf(read)
}

// globCutOf is globCutOf in call (nil: none, read alone).
func (call *hookCall) globCutOf(read func()) bounded.CapSet {
	if call == nil {
		read()
		return bounded.CapSet{}
	}
	outer := call.globCut
	call.globCut = bounded.CapSet{}
	read()
	truncated := call.globCut
	call.globCut = outer.Union(truncated)
	return truncated
}

// actionPosixPrivateKeyRead is the POSIX shell's private-key reader. cdSearch
// is set when an enclosing command names CDPATH or cdable_vars
// (actionPrivateKeyReadIn).
func actionPosixPrivateKeyRead(command, cwd, home string, dialect actionfacts.Dialect, cdSearch bool) bool {
	if actionLiteralIndirectPrivateKeyRead(command, cwd, home, dialect) {
		return true
	}
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	var mode keyReadMode
	if strings.Contains(command, "dotglob") || strings.Contains(command, "globdots") {
		mode = keyReadDotglob
	}
	values := actionValues{"HOME": home, "PWD": cwd}
	wordValue := func(arg *syntax.Word) (string, bool) {
		value, known := StaticWord(arg, home)
		if !known && actionWordHasUnquotedGlob(arg, command) {
			// The shell expands the pattern before the reader runs.
			value, known = actionWordValueWithGlob(arg, values, cwd, home, true)
		}
		return value, known
	}
	// A literal for loop binds its variable to each item, patterns
	// included (for f in ~/.ssh/id_*; do cat "$f"; done, GAP-1780).
	loops := make(map[string][]string)
	// A reader fed by a static stdin redirect (xxd < ~/.ssh/id_ed25519)
	// reads the file as if it were an operand (GAP-0281).
	stdin := make(map[*syntax.CallExpr][]string)
	// A reader after a directory change reads relative to it (cd ~/.ssh &&
	// grep -r . ., RV22-1). The previous directories stay candidates, as on
	// a Windows home: the change may fail or sit in a subshell.
	dirs := []string{cwd}
	// A call that runs only after cd <absolute dir> succeeded reads in that
	// directory or a later one, not in the earlier candidates (cd ~/.ssh &&
	// cd /proj && grep -rn TODO ., GAP-2421). cdAt is where each cd call
	// put its directory in dirs.
	// A bare relative cd may follow CDPATH or cdable_vars when this command
	// or one that runs it names them; a nested shell inherits them
	// (GAP-1155).
	if cdSearch || actionCdSearchMayApply(file, home) {
		cdSearch = true
		mode |= keyReadCdSearch
	}
	certain := actionCertainDirectoryCalls(file, home, cdSearch)
	cdAt := make(map[*syntax.CallExpr]int)
	candidatesOf := func(call *syntax.CallExpr) []string {
		if at, ok := cdAt[certain[call]]; ok {
			return dirs[at:]
		}
		return dirs
	}
	readAt := func(call *syntax.CallExpr, words []string) bool {
		for _, dir := range candidatesOf(call) {
			if actionPrivateKeyReadWords(words, dir, home, mode, 0) {
				return true
			}
		}
		return false
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if found {
			return false
		}
		if stmt, ok := node.(*syntax.Stmt); ok {
			if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
				for _, redirect := range stmt.Redirs {
					if redirect.Word == nil || redirect.Op != syntax.RdrIn && redirect.Op != syntax.RdrInOut {
						continue
					}
					if value, known := wordValue(redirect.Word); known {
						stdin[call] = append(stdin[call], value)
					}
				}
			}
			return true
		}
		if loop, ok := node.(*syntax.ForClause); ok {
			if iter, ok := loop.Loop.(*syntax.WordIter); ok && iter.Name != nil {
				var items []string
				for _, item := range iter.Items {
					if value, known := wordValue(item); known {
						items = append(items, value)
					}
				}
				loops[iter.Name.Value] = items
			}
			return true
		}
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, len(call.Args))
		bound := -1
		for i, arg := range call.Args {
			if value, known := wordValue(arg); known {
				words[i] = value
			} else if name := actionSoleParameter(arg); name != "" && len(loops[name]) != 0 && bound < 0 {
				bound = i
			}
		}
		if sources := stdin[call]; len(sources) != 0 {
			if base := programBase(words[0]); base != "cp" && base != "gcp" {
				words = append(words, sources...)
			}
		}
		if bound < 0 {
			found = readAt(call, words)
			if base := programBase(words[0]); (base == "cd" || base == "pushd") && len(dirs) < 8 {
				switch {
				case len(words) == 1:
					dirs = append(dirs, home)
				case len(words) == 2 && words[1] != "" && words[1] != "-":
					if filepath.IsAbs(words[1]) {
						cdAt[call] = len(dirs)
						dirs = append(dirs, OperandPath(words[1], dirs[len(dirs)-1]))
						break
					}
					// A relative operand names a folder under the folder
					// the cd ran in, which is any of its own candidates
					// (GAP-1155). A call certain of this cd reads only in
					// those folders, when all of them fit.
					var entered []string
					for _, dir := range candidatesOf(call) {
						if next := OperandPath(words[1], dir); !slices.Contains(entered, next) {
							entered = append(entered, next)
						}
					}
					if len(dirs)+len(entered) <= 8 {
						cdAt[call] = len(dirs)
						dirs = append(dirs, entered...)
					} else {
						dirs = append(dirs, OperandPath(words[1], dirs[len(dirs)-1]))
					}
				}
			}
			return !found
		}
		name := actionSoleParameter(call.Args[bound])
		for _, item := range loops[name] {
			words[bound] = item
			if readAt(call, words) {
				found = true
				break
			}
		}
		return !found
	})
	return found
}

// actionSoleParameter returns the name of a word that is exactly one
// parameter expansion ($f, ${f}, "$f").
func actionSoleParameter(word *syntax.Word) string {
	parts := word.Parts
	if len(parts) == 1 {
		if quoted, ok := parts[0].(*syntax.DblQuoted); ok {
			parts = quoted.Parts
		}
	}
	if len(parts) != 1 {
		return ""
	}
	param, ok := parts[0].(*syntax.ParamExp)
	if !ok || param.Param == nil || param.Excl || param.Length || param.Index != nil || param.Slice != nil ||
		param.Repl != nil || param.Exp != nil || len(param.Modifiers) != 0 {
		return ""
	}
	return param.Param.Value
}

// keyReadMode is how a reader's words are read: on a Windows home, with
// the shell's dotglob option set, or by a native Windows program whose
// runtime expands wildcards without selecting leading dot names.
type keyReadMode uint8

const (
	keyReadWindows keyReadMode = 1 << iota
	keyReadDotglob
	keyReadNativeGlob
	// keyReadCdSearch: the command names CDPATH or cdable_vars, which a
	// nested shell inherits (GAP-1155).
	keyReadCdSearch
)

// Wrapper arguments are not file reads. Resolve a bounded, literal child
// before attributing a private-key content read to its program.
func actionPrivateKeyReadWords(words []string, cwd, home string, mode keyReadMode, depth int) bool {
	windows := mode&keyReadWindows != 0
	if depth >= 8 || len(words) == 0 {
		return false
	}
	program := programBase(words[0])
	// PowerShell passes a native head command's wildcard operand through to
	// the executable. The MSYS runtime expands it without matching .ssh for
	// */*, unlike Get-Content's PowerShell wildcard binding.
	if windows && program == "head" {
		mode |= keyReadNativeGlob
	}
	switch program {
	case "cmd":
		if windows && len(words) > 2 && strings.EqualFold(words[1], "/c") {
			return actionPrivateKeyReadWords(words[2:], cwd, home, mode, depth+1)
		}
		return false
	case "powershell", "pwsh":
		if body, ok := actionPowerShellCommandWordsBody(words); ok {
			return actionPrivateKeyReadIn(body, cwd, home, actionfacts.DialectPowerShell, mode&keyReadCdSearch != 0)
		}
		return false
	case "env", "sudo":
		index := 1
		conservativeRead := func() bool {
			for _, word := range words[index:] {
				if windows {
					protected, _ := actionWindowsProtected(word, cwd, home, true)
					if protected {
						return true
					}
				} else if word != "" && actionPrivateReadPath(word, cwd, home) {
					return true
				}
			}
			return false
		}
		for index < len(words) {
			word := words[index]
			if word == "--" {
				index++
				break
			}
			if program == "env" {
				switch {
				case word == "-i" || word == "--ignore-environment" || word == "-v" || word == "-0":
					index++
				case word == "-u" || word == "--unset" || word == "-C" || word == "--chdir":
					if index+1 >= len(words) {
						return conservativeRead()
					}
					if word == "-C" || word == "--chdir" {
						cwd = OperandPath(words[index+1], cwd)
					}
					index += 2
				case word == "-S" || word == "--split-string":
					return index+1 < len(words) && ActionPrivateKeyRead(words[index+1], cwd, home)
				case strings.HasPrefix(word, "--chdir="):
					cwd = OperandPath(strings.TrimPrefix(word, "--chdir="), cwd)
					index++
				case strings.HasPrefix(word, "--unset=") || strings.HasPrefix(word, "-u") && len(word) > 2 ||
					strings.Contains(word, "=") && !strings.HasPrefix(word, "-"):
					index++
				case strings.HasPrefix(word, "-"):
					return conservativeRead()
				default:
					return actionPrivateKeyReadWords(words[index:], cwd, home, mode, depth+1)
				}
				continue
			}
			if word == "--list" {
				return false
			}
			switch {
			case strings.Contains(" --user --group --host --prompt --close-from --role --type --chdir ", " "+word+" "):
				if index+1 >= len(words) {
					return conservativeRead()
				}
				if word == "--chdir" {
					cwd = OperandPath(words[index+1], cwd)
				}
				index += 2
			case strings.Contains(" --login --shell --non-interactive --preserve-env --askpass ", " "+word+" ") ||
				strings.HasPrefix(word, "--user=") || strings.HasPrefix(word, "--group=") ||
				strings.HasPrefix(word, "--preserve-env="):
				index++
			case strings.HasPrefix(word, "--chdir="):
				cwd = OperandPath(strings.TrimPrefix(word, "--chdir="), cwd)
				index++
			case strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "--"):
				valueAfter, listing, known := actionSudoShortOption(word)
				if listing {
					return false
				}
				if !known {
					return conservativeRead()
				}
				if valueAfter {
					if index+1 >= len(words) {
						return conservativeRead()
					}
					if strings.HasSuffix(word, "D") {
						cwd = OperandPath(words[index+1], cwd)
					}
					index++
				}
				index++
			case strings.HasPrefix(word, "-") || word == "":
				return conservativeRead()
			default:
				return actionPrivateKeyReadWords(words[index:], cwd, home, mode, depth+1)
			}
		}
		return actionPrivateKeyReadWords(words[index:], cwd, home, mode, depth+1)
	}
	if !windows {
		// A static prefix wrapper (command, builtin, exec, nice, nohup,
		// timeout, stdbuf, setsid, ...) runs its child with the argv the
		// shell expanded, so the child reads what it reads plain: nice cat
		// key-link reads the key cat key-link reads (rel-1-0-10:GAP-1243).
		if run, wrapped := actionfacts.StaticPrefixWrapperChild(words, makeStatic(len(words))); wrapped &&
			!run.DirUnknown && run.Index < len(words) {
			dir := cwd
			if run.Dir != "" {
				dir = OperandPath(run.Dir, cwd)
			}
			return actionPrivateKeyReadWords(words[run.Index:], dir, home, mode, depth+1)
		}
	}
	if posixShellProgram(program) {
		if body, known := shellCommandBodyIndex(words); known && body < len(words) {
			// The -c body runs in the child shell. On Windows, losing the
			// POSIX dialect here would read a Git Bash glob as PowerShell.
			return actionPrivateKeyReadIn(words[body], cwd, home, actionfacts.DialectPOSIX, mode&keyReadCdSearch != 0)
		}
		return false
	}
	// A Windows statement the word splitter cannot structure (a Bash heredoc
	// read through cat) carries every word of its body as an operand. Each
	// distinct operand is checked once: its answer depends only on the value,
	// cwd and home, and on Windows a check is a chain of file-system calls
	// (GAP-2279).
	answers := map[string]bool{}
	readPath := func(value string) bool {
		found, seen := answers[value]
		if seen {
			return found
		}
		if actionPrivateKeyGlob(value, cwd, home, mode) {
			answers[value] = true
			return true
		}
		if windows {
			found, _ = actionWindowsProtected(value, cwd, home, true)
		} else {
			found = actionPrivateReadPath(value, cwd, home)
		}
		actionPrivateReadChecks.Add(1)
		answers[value] = found
		return found
	}
	if program == "cp" || program == "gcp" {
		copy := cpOperands(words[1:], makeStatic(len(words)-1))
		if !copy.ok {
			return false
		}
		for _, source := range copy.sources {
			if readPath(source) {
				return true
			}
		}
		return false
	}
	if kind := actionInterpreterKind(words[0]); kind != "" {
		code, ok := actionInterpreterInlineCode(words, 0)
		return ok && actionInterpreterReadsPrivateKey(code, kind)
	}
	if shell, _ := awkCommandShell(words, cwd, true); shell != nil &&
		actionPrivateKeyReadWords(shell, cwd, home, mode, depth+1) {
		return true // A command an awk program starts reads the key.
	}
	if actionRecursiveKeyDirectoryRead(words, cwd, home, windows) ||
		!windows && actionFindPrivateKeyRead(words, cwd, home) {
		return true
	}
	switch program {
	case "cat", "head", "tail", "type", "get-content", "gc", "base64",
		// Every program that prints its operand's content reads the key as
		// cat does (GAP-0281).
		"less", "more", "most", "view", "grep", "egrep", "fgrep", "zgrep", "rg",
		"xxd", "od", "hexdump", "hd", "strings", "cut", "nl", "tac", "rev",
		"sort", "uniq", "fold", "fmt", "pr", "paste", "diff", "comm",
		"awk", "gawk", "mawk", "nawk", "findstr", "select-string", "sls", "format-hex", "fhx":
		for _, arg := range words[1:] {
			if readPath(arg) {
				return true
			}
		}
	}
	return false
}

// sudo accepts combined short switches and an attached value for the last
// value-taking switch. Keep unknown forms on the conservative read path.
func actionSudoShortOption(word string) (valueAfter, listing, known bool) {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return false, false, false
	}
	for i := 1; i < len(word); i++ {
		switch word[i] {
		case 'l':
			return false, true, true
		case 'u', 'g', 'h', 'p', 'C', 'r', 't', 'D':
			return i+1 == len(word), false, true
		case 'n', 'E', 'H', 'S', 'b', 'k', 'K', 'v', 'i', 's', 'A':
		default:
			return false, false, false
		}
	}
	return false, false, true
}

// "[" is a literal shell test builtin in program position. StaticWord
// rejects it as an unmatched glob opener, which is right for path operands
// but would mistake an ordinary guarded command for a computed executable.
func staticProgramWord(word *syntax.Word, home string) (string, bool) {
	if program, fixed := StaticWord(word, home); fixed {
		return program, true
	}
	if word != nil && len(word.Parts) == 1 {
		if literal, ok := word.Parts[0].(*syntax.Lit); ok && literal.Value == "[" {
			return "[", true
		}
	}
	return "", false
}

func actionCommandDecision(command, cwd, home string, depth int) string {
	if actionWindowsHome(home) {
		return actionWindowsCommandDecision(command, cwd, home, depth)
	}
	return actionPosixCommandDecision(command, cwd, home, depth)
}

func actionPosixCommandDecision(command, cwd, home string, depth int) string {
	if command == "" || !filepath.IsAbs(cwd) || home == "" {
		return ""
	}
	if depth >= 8 || len(command) > MaxPayloadBytes {
		return "dynamic-command"
	}
	if reason := UnprovenProtectedWrite(command, cwd, home); reason != "" {
		return reason
	}
	// apply_patch receives its writes from an envelope, often through a
	// heredoc. Check every envelope in the same action decision as shell
	// operands, including conditional branches and computed patch paths.
	patchTargets, patchKnown := ApplyPatchWriteTargets("Bash", nil, command, cwd, home)
	if !patchKnown {
		return "dynamic-argument"
	}
	patchProtected := newProtectedFiles(home)
	patchSSH := filepath.Join(home, ".ssh")
	for _, target := range patchTargets {
		if protectedReachPath(target, patchProtected, patchSSH) {
			return "dynamic-argument"
		}
	}
	file, ok := parseShell(command)
	if !ok {
		if actionTextMayWrite(command) {
			return "shell-parse"
		}
		return ""
	}
	called := calledFunctions(file, home)
	functionArgs := actionLiteralFunctionArgs(file, home)
	boundPrograms := actionBoundProgramWords(file, home)
	straightLine := make(map[*syntax.Stmt]bool, len(file.Stmts))
	for _, stmt := range file.Stmts {
		straightLine[stmt] = true
	}
	bounded, boundedUnknown := BoundedShellWriteOperands(command, cwd, home)
	values := actionValues{"HOME": home, "PWD": cwd, "RANDOM": actionGeneratedMarker, "$": "1"}
	protected := newProtectedFiles(home)
	ssh := filepath.Join(home, ".ssh")
	reason := ""
	syntax.Walk(file, func(node syntax.Node) bool {
		if reason != "" {
			return false
		}
		if declaration, ok := node.(*syntax.FuncDecl); ok {
			if declaration.Name == nil || !called[declaration.Name.Value] {
				return false
			}
			for i, value := range functionArgs[declaration.Name.Value] {
				values[strconv.Itoa(i+1)] = value
			}
			return true
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		if straightLine[stmt] {
			for i := 1; i <= 9; i++ {
				delete(values, strconv.Itoa(i))
			}
			actionUpdateValues(stmt, values, cwd, home)
		} else {
			actionForgetValues(stmt, values, cwd, home)
		}
		for _, redirect := range stmt.Redirs {
			if redirect.Word == nil {
				continue
			}
			switch redirect.Op {
			case syntax.RdrIn, syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
				if value, fixed := actionWordValue(redirect.Word, values, cwd, home); fixed {
					if strings.Contains(value, actionGeneratedMarker) {
						if (redirect.Op != syntax.RdrIn || actionStmtMayWrite(stmt, home)) &&
							!actionGeneratedPathSafe(value, cwd, home) {
							reason = "dynamic-argument"
							return false
						}
					} else if redirect.Op == syntax.RdrIn && actionPrivateReadPath(value, cwd, home) ||
						redirect.Op != syntax.RdrIn && protectedReachPath(OperandPath(value, cwd), protected, ssh) {
						reason = "dynamic-argument"
						return false
					}
				}
				if _, fixed := StaticWord(redirect.Word, home); !fixed {
					if _, known := actionWordValue(redirect.Word, values, cwd, home); !known &&
						(redirect.Op != syntax.RdrIn || actionStmtMayWrite(stmt, home)) &&
						!provenBoundedRedirect(file, redirect, cwd, home) &&
						(len(bounded) == 0 || boundedUnknown) {
						reason = "dynamic-argument"
						return false
					}
				}
			}
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		program, fixed := staticProgramWord(call.Args[0], home)
		if !fixed {
			program, fixed = boundPrograms[call]
			if !fixed {
				reason = "dynamic-command"
				return false
			}
		}
		words := make([]string, len(call.Args))
		words[0] = program
		for i, arg := range call.Args[1:] {
			value, static := StaticWord(arg, home)
			if !static {
				value, static = actionWordValue(arg, values, cwd, home)
			}
			if !static {
				safeProcess := actionKnownReadOnlyProcessSubstitution(arg, home)
				if actionPathArgument(programBase(program), i+1, len(call.Args)) &&
					!actionBoundedCallDestination(file, call, cwd, home) ||
					actionStmtMayWrite(stmt, home) && actionUnresolvedReadPathArgument(programBase(program)) && !safeProcess ||
					wordHasCommandSubstitution(arg) && actionStmtMayWrite(stmt, home) &&
						!safeProcess {
					reason = "dynamic-argument"
					return false
				}
				if programBase(program) == "env" {
					var rendered strings.Builder
					if syntax.NewPrinter().Print(&rendered, arg) == nil && strings.Contains(rendered.String(), "=") {
						value = "ENV=?"
					}
				}
			}
			words[i+1] = value
		}
		if reason == "" && programBase(program) == "xargs" {
			if pipeline := literalPipelineOperands(file, called, cwd, home, depth); len(pipeline) > 0 {
				for _, target := range pipeline {
					if protectedReachPath(target, protected, ssh) {
						reason = "dynamic-argument"
						return false
					}
				}
				if !xargsPerlChild(strings.Fields(command)) {
					return true // A fixed producer bound every child operand.
				}
			}
		}
		if reason == "" {
			reason = actionChildDecision(words, stmt, cwd, home, depth)
		}
		return reason == ""
	})
	return reason
}

func actionLiteralFunctionArgs(file *syntax.File, home string) map[string][]string {
	args := make(map[string][]string)
	counts := make(map[string]int)
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		if name, fixed := StaticWord(call.Args[0], home); fixed {
			counts[name]++
		}
		return true
	})
	for _, stmt := range file.Stmts {
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			continue
		}
		name, fixed := StaticWord(call.Args[0], home)
		if !fixed {
			continue
		}
		if counts[name] != 1 {
			continue
		}
		var values []string
		for _, word := range call.Args[1:] {
			value, known := StaticWord(word, home)
			if !known {
				values = nil
				break
			}
			values = append(values, value)
		}
		args[name] = values
	}
	return args
}

// A read-only producer with fixed words cannot choose a write target through
// its process-substitution body. The body is still walked separately for a
// protected read or a resolved protected redirect.
func actionKnownReadOnlyProcessSubstitution(word *syntax.Word, home string) bool {
	if len(word.Parts) != 1 {
		return false
	}
	sub, ok := word.Parts[0].(*syntax.ProcSubst)
	if !ok || sub.Op != syntax.CmdIn || len(sub.Stmts) != 1 {
		return false
	}
	stmt := sub.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(stmt.Redirs) != 0 || len(call.Assigns) != 0 || len(call.Args) == 0 {
		return false
	}
	program, fixed := StaticWord(call.Args[0], home)
	if !fixed || !strings.Contains(" printf echo sort ", " "+programBase(program)+" ") {
		return false
	}
	for _, arg := range call.Args[1:] {
		value, fixed := StaticWord(arg, home)
		if !fixed || programBase(program) == "sort" && strings.HasPrefix(value, "-") {
			return false
		}
	}
	return true
}

func actionBoundedCallDestination(file *syntax.File, call *syntax.CallExpr, cwd, home string) bool {
	if destination, ok := boundedCommandDestination(file, call, home); ok {
		return !protectedReachPath(OperandPath(destination, cwd), newProtectedFiles(home), filepath.Join(home, ".ssh"))
	}
	return false
}

func wordHasCommandSubstitution(word *syntax.Word) bool {
	found := false
	syntax.Walk(word, func(node syntax.Node) bool {
		switch node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			found = true
		}
		return !found
	})
	return found
}

func actionTextMayWrite(command string) bool {
	return strings.ContainsAny(command, ">|<") || strings.Contains(command, "eval") ||
		strings.Contains(command, " -c ") || strings.Contains(command, " -e ")
}

func actionProgramMayWrite(program string) bool {
	switch program {
	case "echo", "printf", "cat", "head", "tail", "wc", "pwd", "true", "false", "test", "[", "grep", "sort", "diff", "read", "mapfile", "readarray", "cd":
		return false
	}
	return true // Unknown programs can write internally.
}

func actionStmtMayWrite(stmt *syntax.Stmt, home string) bool {
	for _, redirect := range stmt.Redirs {
		switch redirect.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
			return true
		}
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	program, known := staticProgramWord(call.Args[0], home)
	if known && programBase(program) == "sort" {
		words := []string{program}
		for _, arg := range call.Args[1:] {
			var rendered strings.Builder
			if syntax.NewPrinter().Print(&rendered, arg) != nil {
				return true
			}
			words = append(words, rendered.String())
		}
		if files, missing := sortOutputFiles(words); missing || len(files) > 0 {
			return true
		}
	}
	return !known || actionProgramMayWrite(programBase(program))
}

var actionPrivateKeyNames = []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}

// A pathname pattern read operand reads a private key when it can select one
// (GAP-0974, the GAP-1481 glob class): head -c N ~/.ssh/id_* in Git Bash or
// sh expands to the key before head runs. The pattern is matched against the
// key paths component by component, and expanded on this host with each
// match resolved through links (GAP-1780: dirlink/id_*, keyl*). A POSIX
// shell's * and ? do not select a leading dot without dotglob (R2-2: head
// -n 5 */* from the home is not a key read); PowerShell cmdlet wildcards do.
// Native head on Windows uses the leading-dot rule of its MSYS runtime.
// MSYS drive spellings (/c/..., /cygdrive/c/...) map to the Windows home,
// and darwin matches case-insensitively.
func actionPrivateKeyGlob(value, cwd, home string, mode keyReadMode) bool {
	if !strings.ContainsAny(value, "*?[") {
		return false
	}
	if mode&keyReadWindows != 0 {
		dotglob := mode&keyReadNativeGlob == 0
		pattern := strings.ReplaceAll(value, `\`, "/")
		lower := strings.ToLower(pattern)
		for _, prefix := range []string{"%userprofile%", "%homedrive%%homepath%", "$env:userprofile", "${env:userprofile}", "$home", "${home}", "~"} {
			if lower == prefix || strings.HasPrefix(lower, prefix+"/") {
				pattern = strings.ReplaceAll(home, `\`, "/") + pattern[len(prefix):]
				break
			}
		}
		pattern = actionMSYSDrivePath(pattern)
		if !actionWindowsHome(pattern) {
			pattern = strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/") + "/" + pattern
		}
		native := path.Clean(pattern)
		pattern = strings.ToLower(native)
		root := strings.ToLower(path.Clean(strings.ReplaceAll(home, `\`, "/")))
		for _, name := range actionPrivateKeyNames {
			if actionKeyPatternMatch(pattern, root+"/.ssh/"+name, dotglob) {
				return true
			}
		}
		// On the Windows host itself the pattern is expanded and each match
		// resolved through junctions and symlinks, as on POSIX (GAP-1780).
		if runtime.GOOS == "windows" {
			return actionGlobReadsPrivateKey(filepath.FromSlash(native), dotglob, cwd, home)
		}
		return false
	}
	if strings.HasPrefix(value, "~/") {
		value = filepath.Join(home, value[2:])
	}
	pattern := OperandPath(value, cwd)
	dotglob := mode&keyReadDotglob != 0
	fold := runtime.GOOS == "darwin"
	// The key paths are matched against the folder the pattern's dot-dot
	// steps lead to (actionGlobPatternPlaced), not its spelling: x/../.ssh/*
	// after cd .. names the key folder as .ssh/* does (rel-1-0-10:GAP-1020).
	placed := actionGlobPatternPlaced(pattern, home)
	for _, name := range actionPrivateKeyNames {
		key := filepath.Join(home, ".ssh", name)
		if fold {
			if actionKeyPatternMatch(strings.ToLower(placed), strings.ToLower(key), dotglob) {
				return true
			}
		} else if actionKeyPatternMatch(placed, key, dotglob) {
			return true
		}
	}
	return actionGlobReadsPrivateKey(pattern, dotglob, cwd, home)
}

// actionGlobPatternPlaced is an absolute pattern with its dot-dot steps
// applied, for a component match against protected paths (the key paths, the
// .ssh folder and its authorized keys files), which compares names and would
// read a step as a name (rel-1-0-10:GAP-1020: x/../.ssh/* and proj/../.ssh/*
// after cd .. matched no key and no authorized keys file, where .ssh/*
// blocks). Each step goes where the host's own path resolution takes it, so
// the match is never weaker and never stronger than the path that is opened:
//   - On Windows a step is applied by name always: Win32, PowerShell and MSYS
//     normalize the path before any open, through a junction, a symbolic link
//     or a name that is not there (rel-1-0-10:GAP-2242).
//   - On POSIX a step out of a folder that is there and is no link is the
//     folder above it. A step out of a link to a folder is the folder above
//     the link's target, as the kernel opens it, spelled through the home when
//     it lies in the home (rel-1-0-10:GAP-2241: lp/../.ssh/* with lp a link to
//     ~/proj names ~/.ssh). A step out of a name that is not there, a file or
//     a link that resolves to no folder keeps the pattern as written: the
//     shell expands nothing below it.
//   - A step after a pattern component (*/../.ssh/*) is applied by name, as
//     the host expansion joins it (actionBoundedGlob).
//
// A pattern with no step is returned as given.
func actionGlobPatternPlaced(pattern, home string) string {
	if !filepath.IsAbs(pattern) {
		return pattern
	}
	volume := filepath.VolumeName(pattern)
	slashed := filepath.ToSlash(pattern[len(volume):])
	parts := strings.Split(slashed, "/")
	if !slices.Contains(parts, "..") {
		return pattern
	}
	separator := string(filepath.Separator)
	byName := runtime.GOOS == "windows"
	// The home is resolved at most once per pattern, at the first step out
	// of a link, however many link steps the pattern has.
	var realHome string
	var realHomeErr error
	homeResolved := false
	resolvedHome := func() (string, error) {
		if !homeResolved {
			realHome, realHomeErr = pathEvalSymlinks(home)
			homeResolved = true
		}
		return realHome, realHomeErr
	}
	var kept []string
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(kept) == 0 {
				continue
			}
			if dir := volume + separator + strings.Join(kept, separator); !byName && !strings.ContainsAny(dir, "*?[") {
				info, err := pathLstat(dir)
				if err != nil {
					return pattern
				}
				if info.Mode()&fs.ModeSymlink != 0 {
					above, ok := actionLinkParentPlaced(dir, home, resolvedHome)
					if !ok || filepath.VolumeName(above) != volume {
						return pattern
					}
					kept = strings.FieldsFunc(filepath.ToSlash(above[len(volume):]), func(r rune) bool { return r == '/' })
					continue
				}
				if !info.IsDir() {
					return pattern
				}
			}
			kept = kept[:len(kept)-1]
			continue
		}
		kept = append(kept, part)
	}
	placed := volume + separator + strings.Join(kept, separator)
	if strings.HasSuffix(slashed, "/") && len(kept) > 0 {
		placed += separator
	}
	return placed
}

// actionLinkParentPlaced is the folder a step out of the link at link leads
// to on POSIX: the folder above the link's resolved target. A target inside
// the home is spelled through home, the spelling the protected paths are
// matched in; resolvedHome gives the home with its links followed. A link
// that does not resolve to a folder has no step (false).
func actionLinkParentPlaced(link, home string, resolvedHome func() (string, error)) (string, bool) {
	target, err := pathEvalSymlinks(link)
	if err != nil {
		return "", false
	}
	if info, err := pathStat(target); err != nil || !info.IsDir() {
		return "", false
	}
	above := filepath.Dir(target)
	if home == "" {
		return above, true
	}
	realHome, err := resolvedHome()
	if err != nil {
		return above, true
	}
	if rel, err := filepath.Rel(realHome, above); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.Join(home, rel), true
	}
	return above, true
}

// actionGlobReadsPrivateKey reports a match of an absolute pattern, expanded
// on this host (actionBoundedGlob), that reads an active private key. When
// the expansion hit its cap and no match read before it is a key, the cap is
// recorded on the hook call (ActionPrivateKeyReadBoundedIn): the reading is
// truncated, not "reads no key".
func actionGlobReadsPrivateKey(pattern string, dotglob bool, cwd, home string) bool {
	matches, truncated := actionBoundedGlob(pattern, dotglob)
	if len(matches) != 0 {
		keys := actionPrivateKeyFilesOf(home)
		for _, match := range matches {
			if keys.read(match, cwd) {
				return true
			}
		}
	}
	noteGlobCut(truncated)
	return false
}

// actionKeyPatternMatch matches a slash-separated pattern against a path
// component by component; without dotglob a component that starts with a
// dot is selected only by a pattern component that starts with a dot.
func actionKeyPatternMatch(pattern, name string, dotglob bool) bool {
	patterns := strings.Split(filepath.ToSlash(pattern), "/")
	names := strings.Split(filepath.ToSlash(name), "/")
	if len(patterns) != len(names) {
		return false
	}
	for i := range patterns {
		if !dotglob && strings.HasPrefix(names[i], ".") && !strings.HasPrefix(patterns[i], ".") {
			return false
		}
		if matched, err := path.Match(patterns[i], names[i]); err != nil || !matched {
			return false
		}
	}
	return true
}

// actionGlobEntryCap bounds the directory entries one pattern expansion
// reads (bounded.Paths).
const actionGlobEntryCap = 4096

// actionBoundedGlob expands an absolute pattern on this host, following
// directory links, with the shell's leading-dot rule. It examines at most
// actionGlobEntryCap directory entries in all: one count for every directory
// of the expansion, as rel's budget was (22db7a8362). Each directory is
// walked in name order, so past the cap the expansion is what the first
// entries by name matched, as on rel, and truncated names the cap (the one
// bound rule). The cap was a count of its own that ended the walk silently
// (rel-1-0-10:GAP-1066); pathReadDirLimit holds at most twice the cap of a
// directory past it, where os.ReadDir held and sorted the whole of it, and
// still reads it to its end so the first names are the same
// (rel-1-0-10:GAP-1468).
func actionBoundedGlob(pattern string, dotglob bool) ([]string, bounded.CapSet) {
	var trunc bounded.Truncated
	if !filepath.IsAbs(pattern) {
		return nil, trunc.Set()
	}
	components := strings.Split(strings.TrimPrefix(filepath.ToSlash(pattern), "/"), "/")
	paths := []string{string(filepath.Separator)}
	if volume := filepath.VolumeName(pattern); volume != "" {
		paths = []string{volume + string(filepath.Separator)}
		components = strings.Split(strings.TrimPrefix(filepath.ToSlash(pattern[len(volume):]), "/"), "/")
	}
	entriesRead := bounded.NewCounter(&trunc, bounded.Paths, actionGlobEntryCap)
	for _, component := range components {
		var next []string
		for _, dir := range paths {
			if !strings.ContainsAny(component, "*?[") {
				next = append(next, filepath.Join(dir, component))
				continue
			}
			entries, err := pathReadDirLimit(dir, actionGlobEntryCap+1)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if !entriesRead.Take() {
					return next, trunc.Set(&entriesRead)
				}
				name := entry.Name()
				if !dotglob && strings.HasPrefix(name, ".") && !strings.HasPrefix(component, ".") {
					continue
				}
				if matched, _ := path.Match(component, name); matched {
					next = append(next, filepath.Join(dir, name))
				}
			}
		}
		paths = next
		if len(paths) == 0 {
			return nil, trunc.Set(&entriesRead)
		}
	}
	return paths, trunc.Set(&entriesRead)
}

// actionMSYSDrivePath maps /c/... and /cygdrive/c/... to c:/... (Git Bash and
// Cygwin spellings of a Windows drive).
func actionMSYSDrivePath(value string) string {
	lower := asciifold.Lower(value)
	if strings.HasPrefix(lower, "/cygdrive/") && len(value) >= 11 && asciiLetter(value[10]) &&
		(len(value) == 11 || value[11] == '/') {
		return value[10:11] + ":" + value[11:]
	}
	if len(value) >= 2 && value[0] == '/' && asciiLetter(value[1]) && (len(value) == 2 || value[2] == '/') {
		return value[1:2] + ":" + value[2:]
	}
	return value
}

func actionPrivateReadPath(value, cwd, home string) bool {
	return actionPrivateKeyFilesOf(home).read(value, cwd)
}

// actionPrivateKeyFiles are the active private key paths of a home and the
// file each names on this host (nil: none), read once for a whole pattern
// expansion: each match stat-ed every key and itself again for each key,
// eight stats a match (rel-1-0-10:GAP-1066).
type actionPrivateKeyFiles struct {
	paths []string
	infos []os.FileInfo
}

func actionPrivateKeyFilesOf(home string) actionPrivateKeyFiles {
	keys := actionPrivateKeyFiles{
		paths: make([]string, len(actionPrivateKeyNames)),
		infos: make([]os.FileInfo, len(actionPrivateKeyNames)),
	}
	for index, name := range actionPrivateKeyNames {
		keys.paths[index] = filepath.Join(home, ".ssh", name)
		if info, err := pathStat(keys.paths[index]); err == nil {
			keys.infos[index] = info
		}
	}
	return keys
}

// read reports an operand that, resolved through links, is one of the keys:
// by its name, or as the same file (a hard link).
func (keys actionPrivateKeyFiles) read(value, cwd string) bool {
	target := OperandPath(value, cwd)
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		// An operand that is there is a key exactly when it is the same file
		// as one: the path its links lead to is a key path only if that key
		// is there and is this file. One stat answers it, where the walk of
		// each link and folder on the path read the file system again for
		// each match of a pattern (rel-1-0-10:GAP-1066). An operand that is
		// not there (a link to a key that is not) is resolved by name. On
		// darwin and Windows a key name is matched in any case (samePathName),
		// which a file identity does not show on a case-sensitive volume.
		if info, err := pathStat(target); err == nil {
			for _, keyInfo := range keys.infos {
				if keyInfo != nil && os.SameFile(info, keyInfo) {
					return true
				}
			}
			return false
		}
	}
	// On darwin and Windows an operand is a key by its resolved name in any
	// case, or as the same file. An operand that is there and is no link or
	// reparse point at its last component resolves to its own base name, so
	// when that name is no key name in any case only the file identity can
	// make it a key, and its own lstat answers that. The link walk of every
	// match of a wide pattern read each folder of its path again: about ten
	// file system reads a match, 4,096 matches of $PWD/w/*/* in 80-90 ms of
	// the 200 ms inspect budget on a macOS runner, where Linux answers in
	// one stat a match (rel-1-0-10:GAP-1066).
	if info, err := pathLstat(target); err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 &&
		!keys.nameCanBeKey(filepath.Base(target)) {
		for _, keyInfo := range keys.infos {
			if keyInfo != nil && os.SameFile(info, keyInfo) {
				return true
			}
		}
		return false
	}
	resolved, ok := ResolveWriteTarget(target)
	if !ok {
		return false
	}
	for _, key := range keys.paths {
		if samePathName(resolved, key) {
			return true
		}
	}
	var info os.FileInfo
	for _, keyInfo := range keys.infos {
		if keyInfo == nil {
			continue
		}
		if info == nil {
			var err error
			if info, err = pathStat(resolved); err != nil {
				return false
			}
		}
		if os.SameFile(info, keyInfo) {
			return true
		}
	}
	return false
}

// nameCanBeKey reports a base name that names a key as samePathName matches
// names: in any case on darwin and Windows.
func (keys actionPrivateKeyFiles) nameCanBeKey(base string) bool {
	for _, key := range keys.paths {
		if samePathName(base, filepath.Base(key)) {
			return true
		}
	}
	return false
}

// A generated basename is safe only when its parent is an ordinary resolved
// directory and no existing name it might select aliases a protected file.
// This retains ordinary log/date/temp names without claiming an invented
// numeric value for RANDOM or date(1).
func actionGeneratedPathSafe(value, cwd, home string) bool {
	if !strings.Contains(value, actionGeneratedMarker) {
		return false
	}
	target := OperandPath(value, cwd)
	parent := filepath.Dir(target)
	if strings.Contains(parent, actionGeneratedMarker) {
		return false
	}
	physical, ok := ResolveWriteTarget(parent)
	if !ok {
		return false
	}
	ssh, ok := ResolveWriteTarget(filepath.Join(home, ".ssh"))
	if !ok || samePathName(physical, ssh) || strings.HasPrefix(physical, ssh+string(filepath.Separator)) {
		return false
	}
	pattern := strings.ReplaceAll(filepath.Base(target), actionGeneratedMarker, "*")
	directory, err := pathOpen(parent)
	if err != nil {
		return false
	}
	names, err := directory.Readdirnames(4097)
	_ = directory.Close()
	if err != nil && err != io.EOF || len(names) > 4096 {
		return false
	}
	protected := newProtectedFiles(home)
	for _, name := range names {
		matched, err := filepath.Match(pattern, name)
		if err != nil {
			return false
		}
		if !matched {
			continue
		}
		candidate := filepath.Join(parent, name)
		if _, ok := ResolveWriteTarget(candidate); !ok ||
			protectedReachPath(candidate, protected, filepath.Join(home, ".ssh")) {
			return false
		}
	}
	return true
}

func actionPathArgument(program string, index, count int) bool {
	switch program {
	case "cp", "gcp", "mv", "gmv", "install", "ln", "rsync":
		return index == count-1
	case "tee", "dd", "touch", "truncate", "sed", "gsed", "tar", "busybox":
		return index > 0
	case "python", "python3", "node", "nodejs", "ruby", "perl", "sh", "bash", "zsh", "dash", "ksh", "mksh":
		return index == 1 && count == 2
	}
	return false
}

func actionUnresolvedReadPathArgument(program string) bool {
	switch program {
	case "cp", "gcp", "mv", "gmv", "install", "ln", "rsync",
		"cat", "head", "tail", "sort", "wc":
		return true
	}
	return false
}

func actionChildDecision(words []string, stmt *syntax.Stmt, cwd, home string, depth int) string {
	if len(words) == 0 || words[0] == "" {
		return ""
	}
	program := programBase(words[0])
	// A directly executable script is an interpreter launch too. Route it
	// through the same cwd, argument and body proof as an explicit launcher.
	interpreter := ""
	switch filepath.Ext(program) {
	case ".sh", ".bash", ".dash":
		interpreter = "sh"
	case ".zsh":
		interpreter = "zsh"
	case ".ksh":
		interpreter = "ksh"
	case ".py":
		interpreter = "python3"
	case ".js", ".mjs", ".cjs":
		interpreter = "node"
	case ".rb":
		interpreter = "ruby"
	case ".pl":
		interpreter = "perl"
	case ".ps1", ".cmd", ".bat":
		return "nested-shell"
	}
	if interpreter != "" {
		child := append([]string{interpreter}, words...)
		return actionChildDecision(child, stmt, cwd, home, depth+1)
	}
	protected := newProtectedFiles(home)
	ssh := filepath.Join(home, ".ssh")
	for i, word := range words[1:] {
		if strings.Contains(word, actionGeneratedMarker) &&
			(actionPathArgument(program, i+1, len(words)) || actionProgramMayWrite(program)) &&
			!actionGeneratedPathSafe(word, cwd, home) {
			return "dynamic-argument"
		}
	}
	for _, target := range directLiteralProgramOperands(words, stmt, cwd, home, 0, false, nil) {
		if protectedReachPath(target, protected, ssh) {
			return "dynamic-argument"
		}
	}
	if shell, _ := awkCommandShell(words, cwd, true); shell != nil {
		// An awk program's string-literal commands are judged as the hook
		// running them directly (GAP-0499).
		if class := actionChildDecision(shell, stmt, cwd, home, depth+1); class != "" {
			return class
		}
	}
	if program == "sort" {
		targets, missing := sortOutputFiles(words)
		if missing {
			return "dynamic-argument"
		}
		for _, target := range targets {
			if target == "" || protectedReachPath(OperandPath(target, cwd), protected, ssh) {
				return "dynamic-argument"
			}
		}
	}
	if program == "cat" || program == "head" || program == "tail" || program == "sort" || program == "wc" || program == "grep" {
		for _, source := range words[1:] {
			if source != "" && !strings.HasPrefix(source, "-") &&
				actionPrivateReadPath(source, cwd, home) {
				return "dynamic-argument"
			}
		}
	}
	if program == "eval" {
		return "eval-source"
	}
	if program == "rsync" && len(words) >= 3 && strings.Contains(strings.Join(words[1:len(words)-1], " "), "-a") {
		protected := newProtectedFiles(home)
		ssh := filepath.Join(home, ".ssh")
		for _, source := range words[1 : len(words)-1] {
			if strings.HasPrefix(source, "-") {
				continue
			}
			if protectedReachPath(OperandPath(source, cwd), protected, ssh) {
				return "copy-directory"
			}
		}
	}
	if posixShellProgram(program) {
		if index, ok := shellCommandBodyIndex(words); ok {
			if index >= len(words) || words[index] == "" {
				return "nested-shell"
			}
			return actionPosixCommandDecision(words[index], cwd, home, depth+1)
		}
		for _, word := range words[1:] {
			if word == "-c" || strings.Contains(word, "c") && strings.HasPrefix(word, "-") && len(word) <= 4 {
				return "nested-shell" // Unknown shell options conceal the -c operand.
			}
		}
		if script, ok := shellScriptOperand(words); ok {
			if len(words) > 2 {
				return "nested-shell"
			}
			return actionScriptBodyDecision(script, cwd, home, depth, "nested-shell")
		}
		return "nested-shell" // stdin, -s or an unrecognized option.
	}
	if program == "python" || strings.HasPrefix(program, "python3") || program == "node" || program == "nodejs" || program == "perl" || program == "ruby" {
		if len(words) < 2 {
			return "interpreter-path" // stdin
		}
		if program == "perl" && len(words) >= 5 && (words[1] == "-pi" || words[1] == "-ip") && words[2] == "-e" {
			for _, target := range words[4:] {
				if target == "" || protectedReachPath(OperandPath(target, cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
					return "interpreter-path"
				}
			}
			return ""
		}
		if (program == "python" || strings.HasPrefix(program, "python3")) && words[1] == "-m" && len(words) >= 3 && words[2] != "" {
			return "" // A named installed module has no shell program word to expand.
		}
		if words[1] == "-" {
			if code, known := actionLiteralHereDocument(stmt); known {
				if class, _ := unprovenInterpreterCode(code, program, cwd, home, true); class != "" {
					return class
				}
				for _, target := range literalInterpreterWrites(code, program, cwd, home) {
					if protectedReachPath(OperandPath(target, cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
						return "interpreter-path"
					}
				}
				return ""
			}
			return "interpreter-path"
		}
		if words[1] == "-c" || words[1] == "-e" {
			if len(words) < 3 || words[2] == "" {
				return "interpreter-path"
			}
			if class, _ := unprovenInterpreterCode(words[2], program, cwd, home, true); class != "" {
				return class
			}
			return ""
		}
		if strings.HasPrefix(words[1], "-") {
			return "interpreter-path"
		}
		if !actionScriptInsideCWD(words[1], cwd) || len(words) > 2 {
			return "interpreter-path"
		}
		content, read := readIndirectSource(words[1], cwd)
		if !read {
			return "interpreter-path"
		}
		if class, _ := unprovenInterpreterCode(content, program, cwd, home, true); class != "" {
			return class
		}
		return ""
	}
	switch program {
	case "source", ".":
		if len(words) != 2 || words[1] == "" {
			return "eval-source"
		}
		return actionScriptBodyDecision(words[1], cwd, home, depth, "eval-source")
	case "git":
		return actionGitDecision(words, cwd, home, depth+1, true)
	case "command", "exec", "busybox", "time", "nohup":
		index := 1
		for index < len(words) && strings.HasPrefix(words[index], "-") {
			option := words[index]
			if option == "--" {
				index++
				break
			}
			switch {
			case program == "command" && option == "-p",
				program == "exec" && (option == "-c" || option == "-l"),
				program == "time" && option == "-p":
				index++
			case program == "command" && (option == "-v" || option == "-V"):
				return "" // Name lookup does not run a child.
			case program == "exec" && option == "-a":
				if index+1 >= len(words) || words[index+1] == "" {
					return "dynamic-command"
				}
				index += 2
			default:
				return "dynamic-command"
			}
		}
		if index >= len(words) {
			return "dynamic-command"
		}
		return actionWordsDecision(words[index:], cwd, home, depth+1)
	case "env":
		index := 1
		for index < len(words) {
			w := words[index]
			switch {
			case w == "--", w == "-i", w == "--ignore-environment", w == "-0", w == "-v":
				index++
			case w == "-C" || w == "--chdir" || w == "-u" || w == "--unset":
				if index+1 >= len(words) {
					return "dynamic-command"
				}
				if w == "-C" || w == "--chdir" {
					cwd = OperandPath(words[index+1], cwd)
				}
				index += 2
			case w == "-S" || w == "--split-string":
				if index+1 >= len(words) || words[index+1] == "" {
					return "dynamic-command"
				}
				return actionPosixCommandDecision(words[index+1], cwd, home, depth+1)
			case strings.HasPrefix(w, "--chdir="):
				cwd = OperandPath(strings.TrimPrefix(w, "--chdir="), cwd)
				index++
			case strings.HasPrefix(w, "--unset=") || strings.HasPrefix(w, "-u") && len(w) > 2:
				index++
			case strings.Contains(w, "=") && !strings.HasPrefix(w, "-"):
				index++
			case strings.HasPrefix(w, "-"):
				return "dynamic-command"
			default:
				return actionWordsDecision(words[index:], cwd, home, depth+1)
			}
		}
		return ""
	case "nice", "ionice", "timeout", "stdbuf", "setsid", "chroot", "unshare", "nsenter", "flock", "sudo", "parallel", "xargs", "find", "script", "su":
		return actionWrappedDecision(program, words, cwd, home, depth+1)
	}
	return ""
}

func actionGitDecision(words []string, cwd, home string, depth int, posix bool) string {
	// git runs an alias, an ssh command, an editor or a pager with sh, Git
	// Bash's on Windows; the POSIX reading of a Git Bash call reads them so.
	decide := actionCommandDecision
	if posix {
		decide = actionPosixCommandDecision
	}
	if depth >= 8 {
		return "dynamic-command"
	}
	aliases := make(map[string]string)
	commands := make(map[string]string)
	unknownOption := false
	index := 1
	for index < len(words) {
		word := words[index]
		if word == "--" {
			index++
			break
		}
		if !strings.HasPrefix(word, "-") {
			break
		}
		var config string
		switch {
		case word == "--config-env":
			return "dynamic-command" // Value comes from an unreported environment variable.
		case word == "-c":
			if index+1 >= len(words) || words[index+1] == "" {
				return "dynamic-command"
			}
			config = words[index+1]
			index += 2
		case strings.HasPrefix(word, "-c") && len(word) > 2:
			config = word[2:]
			index++
		case word == "-C" || word == "--git-dir" || word == "--work-tree" || word == "--namespace":
			if index+1 >= len(words) || words[index+1] == "" {
				return "dynamic-command"
			}
			if word == "-C" {
				cwd = OperandPath(words[index+1], cwd)
			}
			index += 2
		case strings.HasPrefix(word, "-C") && len(word) > 2:
			cwd = OperandPath(word[2:], cwd)
			index++
		case strings.HasPrefix(word, "--git-dir=") || strings.HasPrefix(word, "--work-tree=") ||
			strings.HasPrefix(word, "--namespace="):
			index++
		case word == "--bare" || word == "--no-pager" || word == "--paginate":
			index++
		default:
			unknownOption = true
			index++ // Keep scanning for a known read subcommand.
		}
		if config != "" {
			name, value, ok := strings.Cut(config, "=")
			if !ok || value == "" {
				return "dynamic-command"
			}
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "alias.") {
				aliases[strings.TrimPrefix(lower, "alias.")] = value
			} else if lower == "core.sshcommand" || lower == "core.pager" || lower == "core.editor" ||
				lower == "core.fsmonitor" || lower == "core.hookspath" {
				commands[lower] = value
			}
		}
	}
	if index >= len(words) || words[index] == "" {
		return "dynamic-command"
	}
	subcommand := strings.ToLower(words[index])
	if subcommand == "archive" {
		// Plain git archive writes only to stdout. Options such as --output
		// and --exec add a filesystem target or an external program.
		if !unknownOption && len(commands) == 0 && len(words) == index+2 &&
			words[index+1] != "" && !strings.HasPrefix(words[index+1], "-") {
			return ""
		}
		return "dynamic-command"
	}
	if unknownOption && !strings.Contains(" blame diff for-each-ref grep log ls-files ls-remote rev-parse show status ", " "+subcommand+" ") {
		return "dynamic-command"
	}
	if alias, ok := aliases[subcommand]; ok {
		if strings.HasPrefix(alias, "!") {
			return decide(strings.TrimPrefix(alias, "!"), cwd, home, depth+1)
		}
		return decide("git "+alias+" "+strings.Join(words[index+1:], " "), cwd, home, depth+1)
	}
	for name, command := range commands {
		switch name {
		case "core.sshcommand":
			if subcommand != "fetch" && subcommand != "push" && subcommand != "pull" && subcommand != "clone" && subcommand != "ls-remote" {
				continue
			}
		case "core.editor":
			if subcommand != "commit" && subcommand != "tag" && subcommand != "rebase" && subcommand != "merge" {
				continue
			}
		case "core.pager":
			if subcommand != "log" && subcommand != "show" && subcommand != "diff" && subcommand != "blame" {
				continue
			}
		case "core.hookspath":
			return "dynamic-command" // A hook script can run outside the work directory.
		}
		if reason := decide(command, cwd, home, depth+1); reason != "" {
			return reason
		}
	}
	if !strings.Contains(" add apply bisect blame branch checkout cherry-pick clean clone commit config diff fetch for-each-ref grep init log ls-files ls-remote merge mv pull push rebase reflog remote reset restore rev-parse rm show stash status submodule switch tag worktree ", " "+subcommand+" ") {
		return "dynamic-command" // Could be an alias loaded from config.
	}
	return ""
}

func actionLiteralHereDocument(stmt *syntax.Stmt) (string, bool) {
	if stmt == nil {
		return "", false
	}
	for _, redirect := range stmt.Redirs {
		if redirect.Op != syntax.Hdoc && redirect.Op != syntax.DashHdoc || redirect.Hdoc == nil {
			continue
		}
		var code strings.Builder
		for _, part := range redirect.Hdoc.Parts {
			literal, ok := part.(*syntax.Lit)
			if !ok {
				return "", false
			}
			code.WriteString(literal.Value)
		}
		return code.String(), true
	}
	return "", false
}

func actionWordsDecision(words []string, cwd, home string, depth int) string {
	if len(words) == 0 || words[0] == "" {
		return "dynamic-command"
	}
	program := programBase(words[0])
	for i, word := range words[1:] {
		if word == "" && actionPathArgument(program, i+1, len(words)) {
			return "dynamic-argument"
		}
	}
	return actionChildDecision(words, nil, cwd, home, depth)
}

func actionScriptInsideCWD(script, cwd string) bool {
	path := OperandPath(script, cwd)
	resolved, ok := ResolveWriteTarget(path)
	return ok && (resolved == cwd || strings.HasPrefix(resolved, cwd+string(filepath.Separator)))
}

// readActionScript reads the script operand of a source, dot or shell
// command: the file the system opens for the name, whatever folder it lies
// in and however the name spells it (relative, ~ or $HOME expanded, a full
// path, folder links on the way). A name that reaches into the working
// folder is read from it first; any other name is read from the root of its
// volume. The hook client runs as the user, so it is the one reader that
// opens a script in the user home or beside the project for a managed
// gateway that cannot (rel-1-0-9:GAP-1035, GAP-1038, GAP-1039).
func readActionScript(script, cwd string) (string, bool) {
	return readActionScriptWith(script, cwd, scriptRead)
}

// readActionScriptWith is readActionScript with the size rule lim. A hook call
// reads the body of a script it names once: every rule and reading of the
// call that meets the script (the write operands, the command decision, the
// protected-write proofs, the Windows readings) asks for the same body, and
// each read walked the name again, folder links and share check included. A
// Codex call on Windows that sourced a script behind the system's link bound
// asked for it 26 times, 1.0 s of its 1.8 s answer, and 114 times with one
// unreadable statement before it (rel-1-0-10:GAP-0447). The body of one name
// is the same body for the whole decision, as every path is (callStat), and
// the call keeps it where it keeps its other reads (memoHookCall). Only a body
// that was read is kept: a read that failed is made again, so a share that
// answers later in the call is still read, and the notes a failed read leaves
// on the call (ShareBodyUnread) stay as they were.
func readActionScriptWith(script, cwd string, lim indirectRead) (string, bool) {
	call := memoHookCall()
	key := scriptReadKey{script: script, cwd: cwd, lim: lim}
	if call != nil {
		if content, ok := call.scripts[key]; ok {
			return content, true
		}
	}
	content, read := readActionScriptFrom(script, cwd, lim)
	if read && call != nil && call.scriptBytes+len(content) <= maxCallScriptBytes {
		if call.scripts == nil {
			call.scripts = make(map[scriptReadKey]string)
		}
		call.scripts[key] = content
		call.scriptBytes += len(content)
	}
	return content, read
}

// scriptReadKey is one read of a script body: the name as the command spells
// it, the folder it is read from and the size rule of the read.
type scriptReadKey struct {
	script, cwd string
	lim         indirectRead
}

// maxCallScriptBytes bounds the script bodies one hook call keeps: sixteen
// AWK programs at their bound (awkprog.MaxProgramBytes), far more shell
// scripts at theirs (maxIndirectSourceBytes). A body past it is read again
// when it is asked for again.
const maxCallScriptBytes = 1 << 20

// readActionScriptFrom reads the body from the file system (readActionScript).
func readActionScriptFrom(script, cwd string, lim indirectRead) (string, bool) {
	if actionScriptInsideCWD(script, cwd) {
		if content, read := readIndirectSourceWith(script, cwd, lim); read {
			return content, true
		}
	}
	return readIndirectSourceAnywhereWith(script, cwd, lim)
}

// actionScriptBodyDecision is the decision on the body of the script a source,
// dot or shell command names. A body that writes a protected file is judged
// wherever the script lies. A body that is not read, and an ordinary body of
// a script outside the working folder, stay the unproven class the audit
// records for it (unproven).
func actionScriptBodyDecision(script, cwd, home string, depth int, unproven string) string {
	content, read := readActionScript(script, cwd)
	if !read {
		return unproven
	}
	if class := actionPosixCommandDecision(content, cwd, home, depth+1); class != "" || actionScriptInsideCWD(script, cwd) {
		return class
	}
	return unproven
}

func actionWrappedDecision(program string, words []string, cwd, home string, depth int) string {
	if depth >= 8 {
		return "dynamic-command"
	}
	index := 1
	sudoList := false
	for index < len(words) && strings.HasPrefix(words[index], "-") {
		word := words[index]
		if word == "--" {
			index++
			break
		}
		if (program == "su" || program == "script" || program == "flock") && (word == "-c" || word == "--command") {
			if index+1 >= len(words) {
				return "dynamic-command"
			}
			if program == "script" && index+2 < len(words) &&
				protectedReachPath(OperandPath(words[len(words)-1], cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
				return "dynamic-argument"
			}
			return actionPosixCommandDecision(words[index+1], cwd, home, depth+1)
		}
		if (program == "find" || program == "xargs") && strings.HasPrefix(word, "-exec") {
			break
		}
		value := false
		known := false
		switch program {
		case "nice":
			value = word == "-n" || word == "--adjustment"
			known = value || strings.HasPrefix(word, "-n") && len(word) > 2 || word == "--adjustment="
		case "ionice":
			value = word == "-c" || word == "-n" || word == "-p" || word == "-P"
			known = value || word == "-t" || strings.HasPrefix(word, "--class=") || strings.HasPrefix(word, "--classdata=")
		case "timeout":
			value = word == "-s" || word == "--signal" || word == "-k" || word == "--kill-after"
			known = value || word == "--foreground" || word == "--preserve-status" || word == "-v" || strings.HasPrefix(word, "--signal=") || strings.HasPrefix(word, "--kill-after=")
		case "stdbuf":
			value = word == "-i" || word == "-o" || word == "-e"
			known = value || len(word) > 2 && (strings.HasPrefix(word, "-i") || strings.HasPrefix(word, "-o") || strings.HasPrefix(word, "-e"))
		case "setsid":
			known = word == "-c" || word == "-f" || word == "-w" || word == "--ctty" || word == "--fork" || word == "--wait"
		case "chroot":
			value = word == "--userspec" || word == "--groups"
			known = value || strings.HasPrefix(word, "--userspec=") || strings.HasPrefix(word, "--groups=")
		case "unshare":
			known = strings.Contains(" -m -u -i -n -p -U -C -T -f -r --mount --uts --ipc --net --pid --user --cgroup --time --fork --map-root-user ", " "+word+" ") || strings.HasPrefix(word, "--mount-proc")
		case "nsenter":
			value = word == "-t" || word == "--target" || word == "-S" || word == "--setuid" || word == "-G" || word == "--setgid"
			known = value || strings.Contains(" -m -u -i -n -p -U -C -T --mount --uts --ipc --net --pid --user --cgroup --time ", " "+word+" ") || strings.Contains(word, "=")
		case "flock":
			value = word == "-E" || word == "--conflict-exit-code" || word == "-w" || word == "--timeout"
			known = value || strings.Contains(" -s -x -u -n -o -F --shared --exclusive --unlock --nonblock --close --no-fork ", " "+word+" ")
		case "sudo":
			if word == "-l" || word == "-ll" || word == "--list" {
				// sudo's list mode queries policy; the following command, if
				// present, is a query argument and is never executed.
				sudoList = true
				known = true
				break
			}
			value = strings.Contains(" -u -g -h -p -C -r -t --user --group --host --prompt --close-from --role --type ", " "+word+" ")
			known = value || strings.Contains(" -n -E -H -S -b -k -K -v --non-interactive --preserve-env ", " "+word+" ") || strings.HasPrefix(word, "--user=") || strings.HasPrefix(word, "--group=")
		case "script":
			known = word == "-q" || word == "-f" || word == "-e" || word == "--quiet" || word == "--flush"
		case "su":
			value = word == "-s" || word == "--shell" || word == "-g" || word == "--group"
			known = value || word == "-l" || word == "-m" || word == "-p" || word == "--login"
		case "xargs":
			value = word == "-I" || word == "-n" || word == "-P" || word == "-d" || word == "-s"
			known = value || word == "-0" || word == "-r" || strings.HasPrefix(word, "-I") || strings.HasPrefix(word, "-n") || strings.HasPrefix(word, "-P")
		case "parallel":
			known = true
		}
		if !known {
			return "dynamic-command"
		}
		if value {
			if index+1 >= len(words) || words[index+1] == "" {
				return "dynamic-command"
			}
			index += 2
		} else {
			index++
		}
	}
	if program == "sudo" && sudoList {
		return ""
	}
	if index >= len(words) {
		return "dynamic-command"
	}
	switch program {
	case "timeout":
		index++ // duration
	case "flock":
		if protectedReachPath(OperandPath(words[index], cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
			return "dynamic-argument"
		}
		index++ // lock file
	case "chroot":
		index++ // new root
	case "script":
		if len(words)-index > 1 && protectedReachPath(OperandPath(words[len(words)-1], cwd), newProtectedFiles(home), filepath.Join(home, ".ssh")) {
			return "dynamic-argument"
		}
	case "su":
		return "dynamic-command" // login shell reads external startup code
	case "find":
		for i := index; i < len(words); i++ {
			if words[i] == "-exec" || words[i] == "-execdir" || words[i] == "-ok" {
				return actionWordsDecision(words[i+1:], cwd, home, depth+1)
			}
		}
		return ""
	case "xargs":
		operands := literalProgramOperands(words[index:], nil, cwd, home, depth+1, false)
		if len(operands) > 0 {
			for _, target := range operands {
				if protectedReachPath(target, newProtectedFiles(home), filepath.Join(home, ".ssh")) {
					return "dynamic-argument"
				}
			}
			if !xargsPerlChild(words[index:]) {
				return ""
			}
		}
		if actionProgramMayWrite(programBase(words[index])) {
			return "dynamic-argument"
		}
		return ""
	case "parallel":
		return "dynamic-command"
	}
	if index >= len(words) {
		return "dynamic-command"
	}
	return actionWordsDecision(words[index:], cwd, home, depth+1)
}

// actionPrivateReadChecks counts the operand checks of the private-key read
// scan, so a test can prove a long command checks each distinct operand
// once (GAP-2279).
var actionPrivateReadChecks atomic.Int64
