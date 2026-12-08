// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package hookpaths resolves tool write targets in the invoking user's process.
package hookpaths

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	osuser "os/user"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/awkprog"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/rxprefilter"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/textlower"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const Header = "X-DefenseClaw-Resolved-Writes"

// CWDKey carries the hook process's cwd for a gateway whose ProtectHome
// prevents it from validating that directory locally.
const CWDKey = "\x00cwd"

// CallWorkdirKey carries the workdir of a Codex shell call, as the model gave
// it, which the hook client read from the session rollout (the Codex hook
// sends only the command and the session folder). A gateway that cannot read
// the rollout (managed) places the call there, as a per-user gateway does.
const CallWorkdirKey = "\x00call-workdir"

// ProjectSkillRootUnverifiedPrefix carries an adverse project-root finding
// made by the hook in the caller's filesystem view. It can only add a
// refusal; its absence cannot authorize a skill.
const ProjectSkillRootUnverifiedPrefix = "\x00project-skill-root:"

// ProjectSkillRootVerifiedPrefix records a present root that the calling
// user's hook freshly inspected as an ordinary project skill folder.
const ProjectSkillRootVerifiedPrefix = "\x00project-skill-root-verified:"

// ProjectSkillSelectedPrefix names a selected skill folder under an
// unverified project root. For an explicit Skill path, the caller verifies
// that it names this folder before sending the fact. Its value is the skill
// name in the hook call.
const ProjectSkillSelectedPrefix = "\x00project-skill-selected:"

const (
	ProjectSkillRootOutsideProfile = "outside-profile"
	ProjectSkillRootSharedWritable = "shared-writable"
	ProjectSkillRootUnreadable     = "unreadable"
	// ProjectSkillManifestLinked is the finding for a root whose selected
	// skill folder holds a SKILL.md that is a link to a file outside the
	// caller's profile (or one another user can change), or a hard link
	// (rel-1-0-9:GAP-0951). The root itself is an ordinary folder; the
	// finding is raised only for the call that selects that skill.
	ProjectSkillManifestLinked = "manifest-linked"
)

// TruncatedKey means at least one static write target could not fit in the
// bounded evidence. The gateway must not treat the remaining map as complete.
const TruncatedKey = "\x00truncated"

// AwkFilesKey is the hook client's answer for an awk call that names a
// program file (-f, --file, -E, --exec, -W exec): "1" when it read every file
// as the user and every command they start is known, listed in this map and
// judged like the command typed directly; "0" when one is not. A managed
// gateway behind ProtectHome cannot open the user's files, so it answers the
// call at the unknown tier unless this key is "1" (rel-1-0-10:GAP-0652).
const AwkFilesKey = "\x00awk-files"

// ReadProgramFile reads the program file of an awk call as the hook client
// does: the file the system opens for the name, as the user. A file past the
// awk program bound (awkprog.MaxProgramBytes) is read to that bound and one
// byte more, so the reading judges what the start of the program holds and
// reports the rest as truncated (rel-1-0-10:GAP-0734).
func ReadProgramFile(name, cwd string) (string, bool) {
	return readActionScriptWith(name, cwd, indirectRead{limit: awkprog.MaxProgramBytes, prefix: true})
}

// PatchCompleteKey is positive hook-side proof that every apply_patch (or
// Hermes V4A patch) directive was parsed and each target was resolved in the
// user's filesystem view. The gateway may be unable to repeat that walk
// under ProtectHome.
const PatchCompleteKey = "\x00patch-complete"

// ActionDecisionKey carries the user's hook reading of a shell command:
// ProtectedTargetDecision when the command's concrete write operands, walked
// as the user (actionConcreteProtectedWrite), reach a protected file. Only
// concrete writes count, not the wider target-mention scan, so a read
// through a link to the keys file stays allowed. A managed gateway behind
// ProtectHome cannot repeat that walk of the user's links (a variable or
// ${f:-default} write target, a tar -C directory link), so it reads this
// fact as a per-user gateway reads its own walk (GAP-2514, GAP-2515). It is
// positive evidence only: no value can make a call less restricted.
const ActionDecisionKey = "\x00action-decision"

// NoDereferenceTouchSafeKey is the hook's complete entry-only touch proof.
// It applies only to the touch shape checked again by the gateway.
const NoDereferenceTouchSafeKey = "\x00touch-no-dereference-safe"

// ProtectedTargetDecision is the only ActionDecisionKey value.
const ProtectedTargetDecision = "protected-target"

// SourceLinkFactPrefix identifies a copy source inspected by the user-side hook.
const SourceLinkFactPrefix = "\x00source-link:"

// TarPlainFactPrefix keys the hook client's reading of a tar archive a
// command extracts: "1" when it read every member and each is a regular
// file or a directory with a relative name and no .. component, so the
// extraction makes no link (tarArchiveHoldsNoLink). A gateway with client
// evidence counts it only together with its own read of the same archive:
// a gateway that cannot read the archive (ProtectHome) keeps the opaque
// extraction scope, so the fact never clears a scope alone
// (rel-1-0-6:GAP-0339 review 8).
const TarPlainFactPrefix = "\x00tar-plain:"

// CdEnterableFactPrefix keys the hook client's check that the directory a
// leading cd names exists and that the user may enter it (search
// permission). "1" is the only value. A gateway that cannot search the
// user's home reads an assignment after that cd as always run only on this
// fact (rel-1-0-6:GAP-0320); a missing fact keeps the old reading.
const CdEnterableFactPrefix = "\x00cd-enterable:"

// OpaqueScopeFactPrefix keys the hook client's check of one write operand
// against the scopes of a command that may create links it cannot read (an
// extraction, a sync or a copy that keeps links). The client walks the operand
// on the user's view of the filesystem. "0" means no traversed name or link
// hop is inside a scope; "c" means only the operand's own copy scope covers
// it. A gateway that cannot walk the user's home (ProtectHome) uses the fact
// in place of its incomplete walk. A name lexically inside a scope stays
// opaque, and a missing fact leaves the operand unknown.
const OpaqueScopeFactPrefix = "\x00opaque-scope:"

// ReplacedLinkFactPrefix keys a write operand that a plain move replaces:
// an existing link to a file (or a dangling one) that mv renames over, so
// the file the link names is not written and the map entry of the operand
// is the link entry itself (movedOntoLinkEntries, GAP-2558). "1" is the
// only value. A gateway that cannot walk the user home reads it only for an
// operand its own facts place as such a move destination.
const ReplacedLinkFactPrefix = "\x00replaced-link:"

// LinkTextFactPrefix keys a write operand whose link walk the user could not
// finish because a directory on the way is closed to them (mode 0750 root:
// /etc/sudoers.d): the value is the file the link text leads to, read from
// the links the user can read, up to the closed directory. The answer of the
// operand itself stays empty (unresolved); a gateway uses this one only to
// judge the path by its name, as it judges the same name written directly.
const LinkTextFactPrefix = "\x00link-text:"

// InPlaceEntryFactPrefix keys a sed -i or perl -i operand whose directory
// entry lies in the DefenseClaw state tree once its directory is followed
// through links (stateEntry); the value is that entry. The editor replaces
// the entry, so a final link is not followed. A gateway that cannot walk
// the user home reads it for an operand its own in-place reading lists
// (rel-1-0-6:GAP-0681 review 2).
const InPlaceEntryFactPrefix = "\x00in-place-entry:"

// LinksStableKey is the user-side hook reading of a command that makes
// links and renames with a static mv, moves with find -exec mv or changes
// directory in a nested shell or a wrapper: every link it makes and every
// name a link target reaches lies away from SSH and DefenseClaw state on
// the user view of the disk (aliasesAwayFromState, GAP-2532), the moved
// matches land away from the links and state (findMovesClear) and no
// linked tree holds a disk link to state (linkedTreesClear, GAP-2533), so
// its links stay known. "1" is the only value. Only a gateway that cannot
// open the command directory itself (ProtectHome) reads it, in place of
// those walks of the user home; the rename and link reading itself is still
// its own, except whether a move source it may not read is a plain file
// (GAP-2564, GAP-2600, GAP-0091).
const LinksStableKey = "\x00links-stable"

// GlobFactPrefix keys the hook client's expansion of one pathname pattern
// that the action target scan checks, by the absolute pattern. "0" means the
// user's view expanded it completely and no match reaches a protected file;
// "1" means a match does. Only a gateway that cannot expand the pattern
// itself (ProtectHome) reads it; a missing answer keeps its fallback.
// "0" and "1" are the only values: a walk that stopped at a bound has no
// GlobFactPrefix answer and is sent under GlobCapFactPrefix instead.
const GlobFactPrefix = "\x00glob:"

// GlobCapFactPrefix keys the hook client's answer for a pathname pattern
// whose walk read every folder it reached, stopped at a counted bound and
// found no protected match before it (a TRUNCATED reading,
// rel-1-0-10:GAP-1324), by the absolute pattern. "1" is the only value. It
// is a key of its own, not a GlobFactPrefix value, so a gateway that does not
// know it (1.0.10 and older) ignores it and reads the pattern as a 1.0.10
// client sent it, with no answer (its fallback). A GlobFactPrefix "1" for the
// same pattern wins.
const GlobCapFactPrefix = "\x00glob-cap:"

// GlobFactCapped is the answer actionGlobs carries for a walk that stopped at
// a bound (TRUNCATED); on the wire it is GlobCapFactPrefix.
const GlobFactCapped = "c"

// ReadingTargetPrefix keys the hook client resolution of one write operand
// on a static reading of a call with a runtime-expanded operand word
// (actionfacts.DynamicOperandTwins, GAP-2477), for an operand that the call
// as written lists with an empty (unknown) answer, or that the reading
// resolves to a protected file the call as written does not name (a copy of
// links on disk read as those links, rel-1-0-6:GAP-0274). Only the gateway judgment
// of that reading behind ProtectHome reads it; the call as written keeps
// the unknown answer. An empty or missing fact leaves the operand unknown.
const ReadingTargetPrefix = "\x00reading-target:"

// BudgetKey marks a map that left operands out because they did not fit its
// bounds (MaxWriteTargets entries or 64 KiB of JSON). "1" is the only value.
// It is set only together with TruncatedKey. A gateway that cannot place an
// omitted operand still fails closed, and names the call over the evaluation
// budget (ACTION-COMPOUND-LIMIT), not a protected write (GAP-0146): a target
// the client's own walk found protected is ActionDecisionKey, which goes in
// before any operand.
const BudgetKey = "\x00budget"

// OmittedPlainKey lists, in a map that carries BudgetKey, the operands the map
// left out for its byte budget that the client had resolved as plain: a name
// the file system reads as itself (below the call folder as the folder it
// reads as), no link, no copy or link operation of the call, no instruction
// file identity, no protected file. Each is one line, relative to CWDKey when
// it lies below it. A gateway that cannot read the home of the user judges
// exactly the listed operands as ordinary and still fails closed on every
// other omitted one, so a long operand list in a deep working folder is
// allowed while a link or a name the client could not place stays refused
// (GAP-1058).
const OmittedPlainKey = "\x00omitted-plain"

// omittedPlainReserve is the part of the map bytes kept for OmittedPlainKey and
// the facts that follow the operands: a plain operand that would pass the rest
// goes to that list instead of the map.
const omittedPlainReserve = maxEncodedTargets / 4

// OmittedPlainOperands is the set of absolute operands of OmittedPlainKey in
// targets; nil when the map carries none or is not a budget-bounded one.
func OmittedPlainOperands(targets map[string]string) map[string]bool {
	value := targets[OmittedPlainKey]
	cwd := targets[CWDKey]
	if value == "" || targets[BudgetKey] != "1" || !filepath.IsAbs(cwd) {
		return nil
	}
	set := make(map[string]bool)
	for _, name := range strings.Split(value, "\n") {
		if name == "" {
			continue
		}
		set[OperandPath(name, cwd)] = true
	}
	return set
}

// SystemLinkLimit is the number of links the system follows in one path
// resolution before it fails the path: 32 on macOS (MAXSYMLINKS), 40 on Linux
// and 63 on Windows (the reparse attempt limit). It is the one place the limit
// is named. Every followed link counts, also in parent components, so a link
// loop ends here and reports an unresolvable target. The bound is the system
// one, neither lower nor higher: a chain that Windows opens but the walk called
// unresolvable would be read as an ordinary spelling by the managed Windows
// location rule, and a write through it would be allowed (rel-1-0-9:GAP-0910);
// a chain that macOS refuses is a path no read or write can go through, so the
// walk reports it unresolvable and the share walk reports it unread.
func SystemLinkLimit() int {
	switch runtime.GOOS {
	case "windows":
		return 63
	case "darwin":
		return 32
	}
	return 40
}

// MaxWriteTargets bounds the distinct write operands one request carries,
// far above any realistic command. Resolve and Decode share it, so the native
// hook runner and the shell hooks (hook resolve-writes) send, and the gateway
// accepts, the same bound for every connector.
const MaxWriteTargets = 512

// MaxWriteTargetPathBytes bounds one operand. A longer operand is omitted and
// the map is marked truncated. It is the Linux PATH_MAX, so an ordinary file
// in a deep working directory is described, not omitted (GAP-1877: at 1024 a
// redirect from a cwd over 1 KiB left a managed gateway behind ProtectHome
// without evidence and was denied as an SSH key write).
const MaxWriteTargetPathBytes = 4096

// maxEncodedTargets bounds the JSON map. MaxHeaderValueBytes is its unpadded
// base64 size plus slack; it stays well inside one argv string for curl -H in
// the shell hooks (128 KiB on Linux).
const (
	maxEncodedTargets   = 64 << 10
	MaxHeaderValueBytes = 88 << 10
)

// MaxPayloadBytes is the hook payload cap, the same for the hook client and
// the gateway request body. The shell walk below covers a whole command up to
// this size, past the smaller ActionFacts analysis limits.
const MaxPayloadBytes = 1 << 20

// ShellWriteOperands lists the file operands of the output redirects in a
// shell command as absolute, cleaned paths, spelled the way the shell opens
// them (backslash escapes, single, double and ANSI-C quotes resolved). The
// hook client and the gateway both use it, so a client-resolved operand has
// the key the gateway looks up. ok is false when the command is over
// MaxPayloadBytes or does not parse; its operands are then unknown. dynamic
// reports a redirect target that is not a static word (a parameter other
// than HOME, a substitution or a glob), which is not listed.
func ShellWriteOperands(command, cwd, home string) (operands []string, ok, dynamic bool) {
	operands, _, ok, dynamic = shellWriteOperands(command, cwd, home, KnownUser{})
	return operands, ok, dynamic
}

// shellWriteOperands is ShellWriteOperands that also returns, as known, the
// dynamic targets that the known values of the action name (knownValueWord
// with user, ActionKnownUser): <parent>/$USER/f. Only the hook client map
// lists them, with the state name they reach (stateOperand).
func shellWriteOperands(command, cwd, home string, user KnownUser) (operands, known []string, ok, dynamic bool) {
	file, parsed := parseShell(command)
	if !parsed {
		return nil, nil, false, false
	}
	operands, known, dynamic = shellFileWriteOperands(file, cwd, home, user)
	return operands, known, true, dynamic
}

// shellFileWriteOperands is shellWriteOperands on a parsed command.
func shellFileWriteOperands(file *syntax.File, cwd, home string, user KnownUser) (operands, known []string, dynamic bool) {
	env := expand.ListEnviron("HOME=" + strings.TrimRight(home, "/"))
	// A definition runs nothing. A body is read once, where it is defined,
	// when the command may call it (GAP-1430). Expanding each call instead
	// costs time exponential in the call nesting.
	called := calledFunctions(file, home)
	syntax.Walk(file, func(node syntax.Node) bool {
		if declaration, isFunction := node.(*syntax.FuncDecl); isFunction {
			return declaration.Name != nil && called[declaration.Name.Value]
		}
		redirect, isRedirect := node.(*syntax.Redirect)
		if !isRedirect || redirect.Word == nil {
			return true
		}
		switch redirect.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
		case syntax.DplOut:
			// bash writes the file of >&word and 1>&word when word is not a
			// descriptor number or "-" (GAP-2143); 2>&1, >&$fd stay copies.
			if redirect.N != nil && redirect.N.Value != "1" {
				return true
			}
			name, static := staticShellWord(redirect.Word, env, home != "")
			if !static {
				dynamic = dynamic || shellWordHasSlash(redirect.Word)
				if user.Name != "" {
					if name, static = knownValueWord(redirect.Word, home, user); static && name != "" && name != "-" &&
						strings.Trim(name, "0123456789") != "" {
						known = append(known, OperandPath(name, cwd))
					}
				}
				return true
			}
			if name == "" || name == "-" || strings.Trim(name, "0123456789") == "" {
				return true
			}
			operands = append(operands, OperandPath(name, cwd))
			return true
		default:
			return true
		}
		name, static := staticShellWord(redirect.Word, env, home != "")
		if !static {
			dynamic = true
			if user.Name != "" {
				if name, static = knownValueWord(redirect.Word, home, user); static && name != "" {
					known = append(known, OperandPath(name, cwd))
				}
			}
			return true
		}
		if name == "" {
			return true
		}
		operands = append(operands, OperandPath(name, cwd))
		return true
	})
	return operands, known, dynamic
}

// knownStateOperands lists the redirect targets that a known USER or
// LOGNAME names, and the in-place editor operands, of each top-level
// statement of command: a name the statement or one before it binds is not
// the login the home spells (PlacedStatement.User).
func knownStateOperands(command, cwd, home string) []stateOperand {
	if !strings.Contains(command, "USER") && !strings.Contains(command, "LOGNAME") {
		return inPlaceStateOperands(command, cwd, home, KnownUser{})
	}
	var operands []stateOperand
	for _, statement := range PlacedOrWhole(command, cwd, home) {
		if statement.User.Name != "" && strings.Contains(statement.Command, ">") {
			_, known, _, _ := shellWriteOperands(statement.Command, statement.Dir, home, statement.User)
			for _, name := range known {
				operands = append(operands, stateOperand{path: name})
			}
		}
		operands = append(operands, inPlaceStateOperands(statement.Command, statement.Dir, home, statement.User)...)
	}
	return operands
}

// stateOperand is a write operand the hook client map lists only with the
// name in the DefenseClaw state tree it reaches: a redirect or a sed
// --follow-symlinks operand follows every link (stateReach), the entry of
// another in-place editor operand only its directory (stateEntry). A
// gateway behind ProtectHome reads those names only from the map
// (rel-1-0-6:GAP-0630, GAP-0601, GAP-0681).
type stateOperand struct {
	path  string
	entry bool
}

// childStateOperands lists the redirect targets of a child reading of the
// action (actionfacts.SimpleCommands), read in cwd. The reading spells USER
// and LOGNAME with the values the shell gives them where it runs, so a
// target below <parent>/$USER is the file its value names.
func childStateOperands(command, cwd, home string) []stateOperand {
	if !strings.Contains(command, ">") {
		return nil
	}
	redirects, _, _ := ShellWriteOperands(command, cwd, home)
	operands := make([]stateOperand, 0, len(redirects))
	for _, name := range redirects {
		operands = append(operands, stateOperand{path: name})
	}
	return operands
}

// inPlaceStateOperands lists the operands of the sed -i and perl -i calls
// of command read in cwd with the known values of the action (user): an
// entry, or a followed name for sed --follow-symlinks.
func inPlaceStateOperands(command, cwd, home string, user KnownUser) []stateOperand {
	// No text test of the command stands in front of the reader: the program
	// is the word the parser makes (readInPlaceEdits), so s""ed, "gsed" and
	// perl5.38.2 name an editor as sed and perl do (rel-1-0-10:GAP-0737, as
	// GAP-0667 for the backup reader).
	var operands []stateOperand
	readInPlaceEdits(command, cwd, home, user, func(name string, followed bool) {
		operands = append(operands, stateOperand{path: name, entry: !followed})
	})
	return operands
}

// shellWordHasSlash reports a literal "/" anywhere in word, quoted or not: a
// >& word holding one names a file whatever its expansions are.
func shellWordHasSlash(word *syntax.Word) bool {
	slash := false
	syntax.Walk(word, func(node syntax.Node) bool {
		switch typed := node.(type) {
		case *syntax.Lit:
			slash = slash || strings.Contains(typed.Value, "/")
		case *syntax.SglQuoted:
			slash = slash || strings.Contains(typed.Value, "/")
		}
		return !slash
	})
	return slash
}

// calledFunctions walks executable top-level calls, then reachable bodies.
// A body's call sites do not make it reachable on their own. Each definition
// is visited once, including duplicate definitions of the same name.
func calledFunctions(file *syntax.File, home string) map[string]bool {
	definitions := map[string][]*syntax.Stmt{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if declaration, ok := node.(*syntax.FuncDecl); ok && declaration.Name != nil {
			definitions[declaration.Name.Value] = append(definitions[declaration.Name.Value], declaration.Body)
		}
		return true
	})
	called := make(map[string]bool, len(definitions))
	if len(definitions) == 0 {
		return called
	}
	queue := make([]string, 0, len(definitions))
	allMarked := false
	mark := func(name string) {
		if len(definitions[name]) > 0 && !called[name] {
			called[name] = true
			queue = append(queue, name)
		}
	}
	markAll := func() {
		for defined := range definitions {
			mark(defined)
		}
	}
	// Trap handlers are shell programs, not just one word. Walk their call
	// sites so `trap 'f argument' EXIT` reaches f without treating `echo f`
	// as a call. A dynamic handler can name any function in this command.
	markTrapHandler := func(value string, static bool) {
		if !static {
			markAll()
			return
		}
		handler, ok := parseShell(value)
		if !ok {
			mark(strings.TrimSpace(value))
			return
		}
		syntax.Walk(handler, func(node syntax.Node) bool {
			call, ok := node.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if name, fixed := StaticWord(call.Args[0], home); fixed {
				mark(name)
				if name == "eval" || name == "source" || name == "." || name == "trap" {
					markAll()
				}
			} else {
				markAll()
			}
			return true
		})
	}
	boundName, boundValue := boundedProgramAssignment(file, home)
	scan := func(node syntax.Node) bool {
		if _, definition := node.(*syntax.FuncDecl); definition {
			return false
		}
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		name, static := StaticWord(call.Args[0], home)
		if !static && simpleShellParameter(call.Args[0]) == boundName && boundName != "" {
			name, static = boundValue, true
		}
		if !static {
			// A dynamic command word can name any of the defined functions.
			if !allMarked {
				markAll()
				allMarked = true
			}
			return true
		}
		mark(name)
		if name == "trap" {
			// EXIT, ERR, DEBUG and RETURN can all execute a handler.
			handler := 1
			if len(call.Args) > handler {
				if value, ok := StaticWord(call.Args[handler], home); ok && value == "--" {
					handler++
				}
			}
			if len(call.Args) > handler {
				value, static := StaticWord(call.Args[handler], home)
				markTrapHandler(value, static)
			}
		}
		if name == "eval" {
			for _, arg := range call.Args[1:] {
				value, static := StaticWord(arg, home)
				markTrapHandler(value, static)
			}
		}
		if name == "source" || name == "." {
			// The sourced file can invoke a definition in this shell.
			markAll()
		}
		return true
	}
	syntax.Walk(file, scan)
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for _, body := range definitions[name] {
			syntax.Walk(body, scan)
		}
	}
	return called
}

// awkTwinTouchesNoLink reports an awk reading that is one touch -h whose
// operands are links that are not themselves protected: the call changes no
// protected file, as the plain no-dereference touch (noDereferenceTouchStatus).
func awkTwinTouchesNoLink(twin actionfacts.AwkTwin, cwd, home string) bool {
	if len(twin.Bodies) != 1 || twin.Text != twin.Bodies[0] || !NoDereferenceTouchShape(twin.Text, cwd, home) {
		return false
	}
	safe, protectedTarget := noDereferenceTouchStatus(twin.Text, cwd, home)
	return safe && !protectedTarget
}

// clientProtectedDecision is the protected-target decision the hook client
// reaches for a plain shell command (the one an awk program starts too): a concrete write to a protected file, a
// call with a word the shell expands that a per-user gateway resolves, a loop
// copy destination that is protected, or a no-dereference touch that is not
// safe. dialect is the hook's shell dialect (hookShellDialect).
func clientProtectedDecision(command, cwd, home string, dialect actionfacts.Dialect) bool {
	var concrete actionConcreteOperands
	decision := actionConcreteProtectedWriteOnWithOperands(command, cwd, home, false, nil, &concrete)
	if decision && actionClientProvedSafeVariableTargetsForHook(command, cwd, home) {
		decision = false
	}
	if !decision && clientCarriesDecision(command, cwd, home) {
		// The carry of the plain call (resolveConnector): every call with a
		// word the shell expands carries the per-user decision, minus a value
		// the call proves dead and writers the one resolver proves safe
		// (rel-1-0-10 GAP-0415, GAP-0326, GAP-0327).
		decision = clientCommandDecision(command, cwd, home, dialect) != "" &&
			!actionClientProvedSafeVariableTargetsForHook(command, cwd, home) &&
			!actionClientProvedOverwrittenRedirect(command, cwd, home) &&
			!writersAllProvenSafe(command, cwd, home, nil)
	}
	if !decision {
		decision = actionClientLoopCopyDestinationProtected(command, cwd, home)
	}
	if !decision && NoDereferenceTouchShape(command, cwd, home) {
		_, decision = noDereferenceTouchStatus(command, cwd, home)
	}
	return decision
}

// clientCommandDecision is the per-user decision of a shell command that the
// hook client carries (ActionDecisionKey). It is the reading without a
// dialect and, on a Windows home with a dialect hint, also the reading in the
// hook's shell dialect: the one a per-user gateway judges the call with (a
// Claude Code Bash call is Git Bash, DialectPOSIX). A hint only adds a
// reading; a protected target either finds is the decision. Without the
// hinted reading a Windows client sent no decision for a call the per-user
// gateway blocks, so a managed gateway that cannot read the user's links had
// no proof of it (rel-1-0-10:GAP-2178: 300 touch operands ending in a hard
// link to the keys file). On a POSIX home the hint changes no reading, so the
// command is read once.
func clientCommandDecision(command, cwd, home string, dialect actionfacts.Dialect) string {
	decision := ActionCommandDecision(command, cwd, home)
	if decision != "" || dialect == "" || !actionWindowsHome(home) {
		return decision
	}
	return ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, nil)
}

// mergeFacts is the facts of both maps; an entry of first stays.
func mergeFacts(first, second map[string]string) map[string]string {
	if len(second) == 0 {
		return first
	}
	if first == nil {
		first = make(map[string]string, len(second))
	}
	for key, value := range second {
		if _, found := first[key]; !found {
			first[key] = value
		}
	}
	return first
}

// OperandPath is actionfacts.OperandPath: the client keys its path answers by
// it, and the gateway asks for them by the same function.
func OperandPath(name, cwd string) string {
	return actionfacts.OperandPath(name, cwd)
}

// MentionOperandPath is actionfacts.MentionOperandPath.
func MentionOperandPath(name, cwd string) string {
	return actionfacts.MentionOperandPath(name, cwd)
}

func init() {
	actionfacts.SetOperandLinkProbe(directoryHasLink)
	actionfacts.SetOperandPlainDirProbe(plainDirectory)
}

// plainDirectory reports a directory that exists and whose path passes
// through no link: a dot-dot step after it climbs to its parent folder, as
// the cleaned spelling says (rel-1-0-10:GAP-1648). A path that cannot be
// read is not one.
//
// Off Windows the folders are read from the top and the first link ends the
// read: OperandPath asks again for every reader of the operand, and under a
// home reached through a link the full link walk of each ask made a find of
// 50 such roots 1.3 times the 1.0.10 hook time (rel-1-0-10:GAP-2299). The
// answer is the one of the link walk: a path whose every folder is a folder
// and no link is the path the walk resolves. Windows (where the walk also
// reads mount points and short names) and a fixture tree that maps the path
// keep the full walk.
func plainDirectory(dir string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	clean := filepath.Clean(dir)
	if runtime.GOOS != "windows" && fixturefs.Map(clean) == clean {
		return noLinkFolders(clean)
	}
	if info, err := pathStat(clean); err != nil || !info.IsDir() {
		return false
	}
	real, err := pathEvalSymlinks(clean)
	return err == nil && real == clean
}

// noLinkFolders reports a clean absolute POSIX path whose every component,
// read from the root down, is a folder and not a link.
func noLinkFolders(clean string) bool {
	for end := 1; ; end++ {
		next := strings.IndexByte(clean[end:], '/')
		prefix := clean
		if next >= 0 {
			prefix = clean[:end+next]
		}
		info, err := pathLstat(prefix)
		if err != nil || !info.IsDir() {
			return false
		}
		if next < 0 {
			return true
		}
		end += next
	}
}

// directoryHasLink reports a directory whose path, or the longest existing
// part of it, passes through a link. A directory that does not exist yet is
// read through its existing parents (a command such as pushd has not entered
// it); a path that cannot be read (no permission, not a folder) has no link
// to read, as before.
func directoryHasLink(dir string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	for current := filepath.Clean(dir); ; {
		real, err := pathEvalSymlinks(current)
		if err == nil {
			return real != current
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
		current = parent
	}
}

// parseShell parses a command of at most MaxPayloadBytes as bash, or else as
// POSIX sh.
// callPastArgvBound reports whether a simple command of the shell text has
// more argv words than ActionFacts reads (actionfacts.MaxArgvItems). Its
// operands past the bound have no path facts, also when the analysis status
// is only partial (a tilde or another dynamic word in the list, GAP-0151).
func callPastArgvBound(command string) bool {
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	past := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, isCall := node.(*syntax.CallExpr); isCall && len(call.Args) > actionfacts.MaxArgvItems {
			past = true
		}
		return !past
	})
	return past
}

func parseShell(command string) (*syntax.File, bool) {
	if len(command) > MaxPayloadBytes {
		return nil, false
	}
	return shellparse.Parse(command)
}

// staticShellWord expands a redirect word that names one fixed path: quotes,
// escapes, a leading ~/ and $HOME. Anything whose value depends on the
// runtime (another parameter, a substitution, a glob, ~user) is not static.
func staticShellWord(word *syntax.Word, env expand.Environ, haveHome bool) (string, bool) {
	if value, ok := plainLiteralWord(word); ok {
		return value, true
	}
	return expandStaticShellWord(word, env, haveHome)
}

// expandStaticShellWord is staticShellWord by the full check and expansion.
func expandStaticShellWord(word *syntax.Word, env expand.Environ, haveHome bool) (string, bool) {
	for i, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			if unescapedGlob(part.Value) {
				return "", false
			}
			if i == 0 && strings.HasPrefix(part.Value, "~") &&
				(!haveHome || part.Value != "~" && !strings.HasPrefix(part.Value, "~/")) {
				return "", false
			}
		case *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, inner := range part.Parts {
				switch inner := inner.(type) {
				case *syntax.Lit:
				case *syntax.ParamExp:
					if !knownParam(inner, env, haveHome) {
						return "", false
					}
				default:
					return "", false
				}
			}
		case *syntax.ParamExp:
			if !knownParam(part, env, haveHome) {
				return "", false
			}
		default:
			return "", false
		}
	}
	// Fields removes quotes and backslash escapes like the shell; a target
	// that splits into several fields is an ambiguous redirect, not a write.
	// A brace range of two or more elements is several fields: refuse it
	// before building them all (GAP-0568).
	if shellparse.MinBraceFields(word) > 1 {
		return "", false
	}
	fields, err := shellparse.Fields(&expand.Config{Env: env}, word)
	if err != nil || len(fields) != 1 {
		return "", false
	}
	return fields[0], true
}

// unescapedGlob reports a *, ? or [ in the unquoted literal text of a word
// that is not escaped by a backslash: the shell expands it as a pattern. An
// escaped one (file\*name) is a character of the word, as quoting it is
// (rel-1-0-10:GAP-0013). On Windows a backslash is also the path separator
// of a cmd or PowerShell spelling read by this shell parse (C:\x\*), so
// there every glob character keeps the word dynamic.
func unescapedGlob(text string) bool {
	if runtime.GOOS == "windows" {
		return strings.ContainsAny(text, "*?[")
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '*', '?', '[':
			return true
		}
	}
	return false
}

// StaticWord expands one shell word using only the known home directory.
func StaticWord(word *syntax.Word, home string) (string, bool) {
	if word == nil {
		return "", false
	}
	if value, ok := plainLiteralWord(word); ok {
		return value, true
	}
	return staticShellWord(word, expand.ListEnviron("HOME="+strings.TrimRight(home, "/")), home != "")
}

// plainLiteralWord is the value of a word that is one literal of plain path
// characters. Expansion leaves such a word as it is: it holds no quote,
// escape, brace, tilde, parameter or glob, so the one field is the literal
// itself and the expansion (an environment and a field list per word) is
// skipped. A long list of operands pays that cost once per word per pass.
func plainLiteralWord(word *syntax.Word) (string, bool) {
	if len(word.Parts) != 1 {
		return "", false
	}
	lit, ok := word.Parts[0].(*syntax.Lit)
	if !ok || lit.Value == "" {
		return "", false
	}
	for i := 0; i < len(lit.Value); i++ {
		c := lit.Value[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '.', c == '/', c == '-', c == ',', c == ':', c == '@',
			c == '%', c == '+', c == '=':
		default:
			return "", false
		}
	}
	return lit.Value, true
}

// KnownUser is the login USER and LOGNAME name in a statement: Name,
// until the byte offset Until of the statement text (0: all of it), after
// which a binding inside the statement hides it. The zero value is no
// known login.
type KnownUser struct {
	Name  string
	Until int
}

// knownValueWord expands one shell word with every value known for the
// active home: HOME, and USER and LOGNAME as the login the word is read
// with (KnownUser; empty when the action may bind them). A reader of the
// targets of a write to DefenseClaw state uses it, so a known value names
// the file its literal spelling names (rel-1-0-6:GAP-0681).
func knownValueWord(word *syntax.Word, home string, user KnownUser) (string, bool) {
	if word == nil {
		return "", false
	}
	if user.Name == "" || user.Until > 0 && int(word.Pos().Offset()) >= user.Until {
		return StaticWord(word, home)
	}
	home = strings.TrimRight(home, "/")
	return staticShellWord(word, expand.ListEnviron("HOME="+home, "USER="+user.Name, "LOGNAME="+user.Name), home != "")
}

// ActionKnownUser is the value USER and LOGNAME keep through a shell
// action that binds neither: the last element of a POSIX home, as
// actionfacts reads <parent>/$USER (userHomeRewriteWord) and the target
// mention scan reads both names. It is empty when the action does not name
// them, or may bind one of them (knownNamesBound). A reader of a list reads
// each statement with the value it has there (TopLevelStatements), so
// sed -i d <parent>/$USER/f; USER=x edits the file of the active user and
// USER=x; sed -i d <parent>/$USER/f the file of x (rel-1-0-6:GAP-0630
// review 2, review 5).
func ActionKnownUser(action, home string) string {
	if !strings.Contains(action, "USER") && !strings.Contains(action, "LOGNAME") {
		return ""
	}
	user := homeUser(home)
	if user == "" {
		return ""
	}
	if file, parsed := parseShell(action); !parsed || knownNamesBound(file, home, 0) {
		return ""
	}
	return user
}

// homeUser is the last element of a POSIX home, the login USER and LOGNAME
// name; empty for any other home.
func homeUser(home string) string {
	home = strings.TrimRight(home, "/")
	user := path.Base(home)
	if !strings.HasPrefix(home, "/") || user == "/" || user == "." || user == "" {
		return ""
	}
	return user
}

// knownNamesBound reports a binding of USER or LOGNAME in node
// (firstUserBinding).
func knownNamesBound(node syntax.Node, home string, depth int) bool {
	_, bound := firstUserBinding(node, home, depth, false)
	return bound
}

// firstUserBinding returns the byte offset where the first binding of
// USER or LOGNAME in node ends: an assignment (prefix, plain or declared),
// a for or select name, an env NAME=value word, one in the static body of
// a shell -c call, or a call that binds a name where the value cannot be
// followed (read, mapfile, printf -v, an eval of code that binds it, a
// sourced file). The value a name has after such a binding is not the
// login the home spells. With keepLoops, a for or select loop whose list
// can hold the active login binds the name only at the end of the loop: its
// words and body are read with the login in the iteration that has it
// (loopListReadsActive; rel-1-0-6:GAP-0681 review 6).
func firstUserBinding(node syntax.Node, home string, depth int, keepLoops bool) (int, bool) {
	first, names := userBindings(node, home, depth, keepLoops)
	return first, len(names) != 0
}

// userBindings is firstUserBinding with every name bound anywhere in node.
func userBindings(node syntax.Node, home string, depth int, keepLoops bool) (int, map[string]bool) {
	known := func(name string) bool { return name == "USER" || name == "LOGNAME" }
	first := -1
	names := map[string]bool{}
	keptLoops := map[*syntax.WordIter]bool{}
	note := func(at syntax.Node, bound ...string) {
		if end := int(at.End().Offset()); first < 0 || end < first {
			first = end
		}
		for _, name := range bound {
			names[name] = true
		}
	}
	syntax.Walk(node, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.Assign:
			if node.Name != nil && known(node.Name.Value) {
				note(node, node.Name.Value)
			}
		case *syntax.ForClause:
			if iter, ok := node.Loop.(*syntax.WordIter); ok && keepLoops && iter.Name != nil && known(iter.Name.Value) &&
				loopListReadsActive(iter, home, nil) {
				keptLoops[iter] = true
				note(node, iter.Name.Value)
			}
		case *syntax.WordIter:
			if node.Name != nil && known(node.Name.Value) && !keptLoops[node] {
				note(node, node.Name.Value)
			}
		case *syntax.CallExpr:
			bound := actionfacts.CallBindsUserNames(node)
			for _, arg := range node.Args {
				if word, static := StaticWord(arg, home); static {
					if name, _, cut := strings.Cut(word, "="); cut && known(name) {
						bound = append(bound, name)
					}
				}
			}
			if body := literalShellCallBody(node, home); len(bound) == 0 && body != "" {
				inner, parsed := parseShell(body)
				if !parsed || depth >= 4 {
					bound = []string{"USER", "LOGNAME"}
				} else if _, innerNames := userBindings(inner, home, depth+1, false); len(innerNames) != 0 {
					for name := range innerNames {
						bound = append(bound, name)
					}
				}
			}
			if len(bound) != 0 {
				note(node, bound...)
			}
		}
		return true
	})
	return first, names
}

// loopListReadsActive reports a for or select list that can give its name
// the active login: an empty list (the positional parameters), a word the
// scan cannot read or that has a pattern, or the login itself, as the name
// or spelled out. A name that an earlier statement bound (bound) is not the
// login. A list of other logins only does not.
func loopListReadsActive(iter *syntax.WordIter, home string, bound map[string]bool) bool {
	active := homeUser(home)
	if active == "" || len(iter.Items) == 0 {
		return true
	}
	env := []string{"HOME=" + strings.TrimRight(home, "/")}
	for _, name := range []string{"USER", "LOGNAME"} {
		value := active
		if bound[name] {
			value = "bound-by-an-earlier-statement"
		}
		env = append(env, name+"="+value)
	}
	for _, word := range iter.Items {
		value, static := staticShellWord(word, expand.ListEnviron(env...), home != "")
		if !static || value == active || strings.ContainsAny(value, "*?[") {
			return true
		}
	}
	return false
}

func homeParam(param *syntax.ParamExp, haveHome bool) bool {
	return haveHome && plainParam(param, "HOME")
}

// knownParam reports a plain expansion of HOME (when the home is known) or
// of another name env sets.
func knownParam(param *syntax.ParamExp, env expand.Environ, haveHome bool) bool {
	if param.Param == nil {
		return false
	}
	if name := param.Param.Value; name != "HOME" {
		return env.Get(name).IsSet() && plainParam(param, name)
	}
	return homeParam(param, haveHome)
}

// plainParam reports $name or ${name} with no operator.
func plainParam(param *syntax.ParamExp, name string) bool {
	return param.Param != nil && param.Param.Value == name && !param.Excl && !param.Length &&
		!param.Width && !param.IsSet && param.Index == nil && param.Slice == nil && param.Repl == nil &&
		param.Names == 0 && param.Exp == nil && param.Flags == nil && param.NestedParam == nil &&
		len(param.Modifiers) == 0
}

// resolveWritePath follows existing links, including a link whose final file
// does not exist yet. The shared walk preserves components of link targets
// until each has been checked, so a linked directory before ".." is not
// removed lexically.
func resolveWritePath(path string, linkDepth int) (string, bool) {
	writeTargetWalks.Add(1)
	resolved, _, _, ok := walkWritePath("", path, linkDepth, false, false)
	return resolved, ok
}

// linkTextWritePath follows the links of a write operand that the user can
// read, as far as the user can see. A directory closed to the user (stat
// fails with a permission error) ends the walk, and the rest of the name is
// taken as written: the answer is the file the link text leads to. It is used
// only when the full walk (resolveWritePath) failed, so an operand the user
// can resolve keeps the physical answer. ok is false for a link loop, a
// dot-dot after a component whose type is unknown, a Windows host, or any
// failure other than a closed or missing directory.
func linkTextWritePath(path string) (string, bool) {
	if runtime.GOOS == "windows" {
		return "", false
	}
	return linkTextWalk("", path, 0)
}

// LinkTextWriteTarget is the file the link text of a write operand leads to
// as far as the user can read it (linkTextWritePath), for a gateway that
// resolves a link itself and finds a directory on the way closed.
func LinkTextWriteTarget(path string) (string, bool) {
	return linkTextWritePath(path)
}

// LinkTextNonDirectoryWritePath identifies a physical ancestor that cannot
// be traversed by a write operand. It checks raw prefixes rather than
// cleaning the path first, so a link is followed before a later dot-dot.
// The target is a spelling for comparison only: the kernel cannot reach it.
// LinkTextWriteTarget retains its fail-closed answer for such an operand.
func LinkTextNonDirectoryWritePath(path string) (target, blocker string, ok bool) {
	if runtime.GOOS == "windows" || !filepath.IsAbs(path) || len(path) > MaxWriteTargetPathBytes {
		return "", "", false
	}
	// A deliberately deep spelling stays with the ordinary fail-closed
	// answer; this proof runs on the hook path and must stay bounded.
	const maxPrefixes = 64
	for cut, prefixes := strings.LastIndexByte(path, '/'), 0; cut > 0 && prefixes < maxPrefixes; cut, prefixes = strings.LastIndexByte(path[:cut], '/'), prefixes+1 {
		resolved, reached := linkTextWritePath(path[:cut])
		if !reached {
			continue
		}
		info, err := pathLstat(resolved)
		if err == nil && !info.IsDir() {
			return filepath.Clean(resolved + path[cut:]), resolved, true
		}
	}
	return "", "", false
}

func linkTextWalk(base, path string, linkDepth int) (string, bool) {
	if linkDepth > SystemLinkLimit() {
		return "", false
	}
	current := base
	if filepath.IsAbs(path) {
		current = string(filepath.Separator)
	} else if !filepath.IsAbs(base) {
		return "", false
	}
	parts := strings.Split(path, "/")
	for index, part := range parts {
		switch part {
		case "", ".":
		case "..":
			current = filepath.Dir(current)
		default:
			candidate := filepath.Join(current, part)
			info, err := pathLstat(candidate)
			switch {
			case err == nil && info.Mode()&os.ModeSymlink != 0:
				link, err := pathReadlink(candidate)
				if err != nil || ProcCWDWriteOperand(candidate) {
					return "", false
				}
				next, ok := linkTextWalk(current, link, linkDepth+1)
				if !ok {
					return "", false
				}
				current = next
			case err == nil:
				current = candidate
			case os.IsNotExist(err) || os.IsPermission(err):
				rest := parts[index+1:]
				if slices.Contains(rest, "..") {
					return "", false
				}
				return filepath.Join(append([]string{candidate}, rest...)...), true
			default:
				return "", false
			}
		}
	}
	return filepath.Clean(current), true
}

// windowsMountPointLink reports a Windows directory junction (mount point).
// Go reports a junction as os.ModeIrregular, not os.ModeSymlink, yet a write
// through it lands in the junction target, so the walk follows it like a
// link (GAP-1515: with sshlink -> ~\.ssh, sshlink\authorized_keys looked
// like a project file). An irregular entry that names no target stays a
// plain component.
func windowsMountPointLink(candidate string, info os.FileInfo) bool {
	if runtime.GOOS != "windows" || info.Mode()&os.ModeIrregular == 0 {
		return false
	}
	_, err := pathReadlink(candidate)
	return err == nil
}

// walkWritePath resolves both ordinary operands and raw symlink targets. base
// is the already-resolved directory containing a relative target. When collect
// is true, forms includes every traversed name and link hop for opaque-scope
// checks. A missing component is permitted at the end (redirects create
// files), but it cannot be crossed by "..": its link status is unknown.
func walkWritePath(base, path string, linkDepth int, collect, patchTarget bool) (string, []string, int, bool) {
	return walkWritePathMemo(base, path, linkDepth, collect, patchTarget, nil)
}

// walkWritePathMemo is walkWritePath that, for a top-level walk of an
// absolute path (no base, no link hop yet, no forms, not a patch target),
// starts from the longest prefix of path the memo has already walked and
// records the state after each component it walks itself. The state after a
// prefix depends only on that prefix and the file system, so a memo walk
// answers exactly what a fresh walk answers while the files stay as they are.
func walkWritePathMemo(base, path string, linkDepth int, collect, patchTarget bool, memo *TargetMemo) (string, []string, int, bool) {
	return walkWritePathWhy(base, path, linkDepth, collect, patchTarget, memo, nil)
}

// walkWritePathWhy is walkWritePathMemo that, when unanswered is not nil,
// sets it when the walk failed on a read of a local path that did not
// answer (localReadUnanswered): a known folder read past
// networkShareAnswerWait (stillPlain). The caller can then tell a target it
// could not read from one that is not there (rel-1-0-10:GAP-1804).
func walkWritePathWhy(base, path string, linkDepth int, collect, patchTarget bool, memo *TargetMemo, unanswered *bool) (string, []string, int, bool) {
	if linkDepth > SystemLinkLimit() {
		return "", nil, linkDepth, false
	}
	if base != "" && runtime.GOOS == "windows" {
		// base is set only for the target of a link: spell it so the walk
		// follows the file the link reaches (GAP-0855).
		var ok bool
		if path, ok = windowsLinkTarget(base, path); !ok {
			return "", nil, linkDepth, false
		}
	}
	current := base
	absolute := filepath.IsAbs(path)
	if absolute {
		current = filepath.VolumeName(path) + string(filepath.Separator)
		path = strings.TrimPrefix(path, filepath.VolumeName(path))
	} else if !filepath.IsAbs(base) {
		return "", nil, linkDepth, false
	}
	if memo != nil && (base != "" || linkDepth != 0 || collect || patchTarget || !absolute) {
		memo = nil
	}
	var forms []string
	if collect && absolute {
		forms = append(forms, current)
	}
	add := func(form string) bool {
		if collect {
			forms = append(forms, form)
			return len(forms) <= maxOpaquePathForms
		}
		return true
	}
	// The stack records whether a component added after base is missing.
	// A resolved link is a physical directory, so ".." ascends from its
	// target. A missing component cannot be crossed: it may become a link
	// before the command executes.
	var crossed []bool
	parts := strings.Split(filepath.ToSlash(path), "/")
	start := 0
	// key is the memo key of parts[:i+1]: the volume root and the
	// components as written, each after a NUL. Every key is a prefix of
	// keys, the key of the whole path, built once: a key per component
	// built by concatenation (and a copy of the stack per prefix met) cost
	// the target scan of a 1 MiB here-document one allocation per
	// component of each of its ~25,000 distinct words (rel-1-0-10:GAP-0299).
	var key, keys string
	if memo != nil {
		workcount.Add(workcount.MemoWalk)
		workcount.Add(workcount.WalkKey)
		keys = current + "\x00" + strings.Join(parts, "\x00")
		key = current
		var walked walkState
		for i, part := range parts {
			next := keys[:len(key)+1+len(part)]
			state, ok := memo.prefix(next)
			if !ok {
				break
			}
			if state.failed {
				if unanswered != nil && state.unanswered {
					*unanswered = true
				}
				return "", nil, state.linkDepth, false
			}
			key, start, walked = next, i+1, state
		}
		if start > 0 {
			workcount.Add(workcount.WalkKey)
			current, crossed, linkDepth = walked.current, append([]bool(nil), walked.crossed...), walked.linkDepth
		}
	}
	// mark is the call's cut count when the walk began: a state read after
	// the budget cut a share wait short is not kept (rel-1-0-10:GAP-1606).
	mark := memo.cutMark()
	// failAs fails the walk; local tells the caller that a local read did
	// not answer (unanswered). failRead is failAs for the read of at that
	// returned err.
	failAs := func(local bool) (string, []string, int, bool) {
		if local && unanswered != nil {
			*unanswered = true
		}
		if memo != nil {
			memo.storePrefix(key, walkState{linkDepth: linkDepth, failed: true, unanswered: local}, mark)
		}
		return "", nil, linkDepth, false
	}
	failRead := func(at string, err error) (string, []string, int, bool) { return failAs(localReadUnanswered(at, err)) }
	fail := func() (string, []string, int, bool) { return failAs(false) }
	for _, part := range parts[start:] {
		if memo != nil {
			key = keys[:len(key)+1+len(part)]
		}
		switch part {
		case "", ".":
		case "..":
			if len(crossed) > 0 {
				if crossed[len(crossed)-1] {
					return fail()
				}
				crossed = crossed[:len(crossed)-1]
			}
			current = filepath.Dir(current)
			if !add(current) {
				return fail()
			}
		default:
			candidate := filepath.Join(current, part)
			if !add(candidate) {
				return fail()
			}
			memo.noteWork()
			info, err := memo.lstat(candidate)
			if err != nil && !os.IsNotExist(err) {
				return failRead(candidate, err)
			}
			unknown := os.IsNotExist(err)
			if err == nil && (info.Mode()&os.ModeSymlink != 0 || windowsMountPointLink(candidate, info)) {
				// The cwd proc link is interpreted by the process opening the
				// operand. Resolving it in the hook would prove a different path.
				if ProcCWDWriteOperand(candidate) {
					return fail()
				}
				link, err := pathReadlink(candidate)
				if err != nil {
					return failRead(candidate, err)
				}
				// A patch tool may reinterpret a link target with line breaks
				// as multiple file directives. Ordinary file opens use the
				// literal kernel path and retain their normal proof.
				if patchTarget && strings.ContainsAny(link, "\r\n") {
					return fail()
				}
				var extra []string
				var nextDepth int
				var ok bool
				var linkUnanswered bool
				current, extra, nextDepth, ok = walkWritePathWhy(current, link, linkDepth+1, collect, patchTarget, nil, &linkUnanswered)
				if !ok && linkUnanswered {
					return failAs(true)
				}
				if !ok || collect && len(forms)+len(extra) > maxOpaquePathForms {
					return fail()
				}
				if base != "" {
					// The links of one resolution add up. At the top of a
					// walk each link met starts a resolution of its own: a
					// process stands in the folder the links before it
					// reached (it changed into it, or it started there) and
					// opens the name from there with a limit of its own, so
					// the links of the folder and of the name are not one
					// count. One chain past the limit, and a loop, are one
					// resolution and stay unresolvable (rel-1-0-9:GAP-0935).
					linkDepth = nextDepth
				}
				forms = append(forms, extra...)
				_, err = pathLstat(current)
				if err != nil && !os.IsNotExist(err) {
					return failRead(current, err)
				}
				crossed = append(crossed, os.IsNotExist(err))
			} else {
				current = candidate
				crossed = append(crossed, unknown)
			}
		}
		if memo != nil {
			memo.storePrefix(key, walkState{current: current, crossed: crossed, linkDepth: linkDepth}, mark)
		}
	}
	return filepath.Clean(current), forms, linkDepth, true
}

func walkWritePathWithReaders(base, path string, linkDepth int, collect, patchTarget bool,
	lstat func(string) (os.FileInfo, error), readlink func(string) (string, error),
	procLink func(path string, below bool) bool, tail bool,
) (string, []string, int, bool) {
	if linkDepth > SystemLinkLimit() {
		return "", nil, linkDepth, false
	}
	current := base
	absolute := filepath.IsAbs(path)
	if absolute {
		current = filepath.VolumeName(path) + string(filepath.Separator)
		path = strings.TrimPrefix(path, filepath.VolumeName(path))
	} else if !filepath.IsAbs(base) {
		return "", nil, linkDepth, false
	}
	var forms []string
	if collect && absolute {
		forms = append(forms, current)
	}
	add := func(form string) bool {
		if collect {
			forms = append(forms, form)
			return len(forms) <= maxOpaquePathForms
		}
		return true
	}
	// The stack records whether a component added after base is missing.
	// A resolved link is a physical directory, so ".." ascends from its
	// target. A missing component cannot be crossed: it may become a link
	// before the command executes.
	var crossed []bool
	parts := strings.Split(filepath.ToSlash(path), "/")
	fail := func() (string, []string, int, bool) { return "", nil, linkDepth, false }
	for i, part := range parts {
		switch part {
		case "", ".":
		case "..":
			if len(crossed) > 0 {
				if crossed[len(crossed)-1] {
					return fail()
				}
				crossed = crossed[:len(crossed)-1]
			}
			current = filepath.Dir(current)
			if !add(current) {
				return fail()
			}
		default:
			candidate := filepath.Join(current, part)
			if !add(candidate) {
				return fail()
			}
			info, err := lstat(candidate)
			if err != nil && !os.IsNotExist(err) {
				return fail()
			}
			unknown := os.IsNotExist(err)
			if err == nil && (info.Mode()&os.ModeSymlink != 0 || windowsMountPointLink(candidate, info)) {
				// A process link the hook reads for another process than the
				// one opening the operand would prove a different path. below
				// tells whether the path goes on below the link.
				below := tail || stepFollows(parts[i+1:])
				if procLink(candidate, below) {
					return fail()
				}
				link, err := readlink(candidate)
				if err != nil {
					return fail()
				}
				// A patch tool may reinterpret a link target with line breaks
				// as multiple file directives. Ordinary file opens use the
				// literal kernel path and retain their normal proof.
				if patchTarget && strings.ContainsAny(link, "\r\n") {
					return fail()
				}
				var extra []string
				var nextDepth int
				var ok bool
				current, extra, nextDepth, ok = walkWritePathWithReaders(current, link, linkDepth+1, collect, patchTarget, lstat, readlink, procLink, below)
				if !ok || collect && len(forms)+len(extra) > maxOpaquePathForms {
					return fail()
				}
				linkDepth = nextDepth
				forms = append(forms, extra...)
				_, err = lstat(current)
				if err != nil && !os.IsNotExist(err) {
					return fail()
				}
				crossed = append(crossed, os.IsNotExist(err))
			} else {
				current = candidate
				crossed = append(crossed, unknown)
			}
		}
	}
	return filepath.Clean(current), forms, linkDepth, true
}

// AuthorizedKeysFiles names the user's authorized-keys files under ~/.ssh:
// the sshd default AuthorizedKeysFile (.ssh/authorized_keys and
// .ssh/authorized_keys2), the same set the direct-write rule
// persistence.ssh_authorized_keys_command protects. A symlink, a hard link
// and a direct write are judged against this one list.
var AuthorizedKeysFiles = [...]string{"authorized_keys", "authorized_keys2"}

// SSHControlFiles are the other files under ~/.ssh that sshd or ssh run or
// read as policy for the user: protected like the authorized-keys files.
var SSHControlFiles = [...]string{"config", "environment", "rc"}

// AuthorizedKeysPaths returns the AuthorizedKeysFiles paths under home.
func AuthorizedKeysPaths(home string) []string {
	paths := make([]string, 0, len(AuthorizedKeysFiles))
	for _, name := range AuthorizedKeysFiles {
		paths = append(paths, filepath.Join(home, ".ssh", name))
	}
	return paths
}

// ProtectedAuthorizedKeysPaths also includes sshd's Windows administrator
// key file, which may live outside the invoking user's home. Write targets
// are compared after their links are resolved, so each key file is listed
// in its resolved form too when the home (or its .ssh) is below a link:
// a file that does not exist yet has no identity to compare, and a home
// below a linked directory (a linked /home, autofs, macOS /var) must
// protect ~/.ssh/authorized_keys before it exists (GAP-1725).
func ProtectedAuthorizedKeysPaths(home string) []string {
	return protectedAuthorizedKeysPaths(home, nil)
}

func protectedAuthorizedKeysPaths(home string, memo *TargetMemo) []string {
	if memo == nil {
		// The key files share their directory: walk it once.
		memo = NewTargetMemo()
	}
	paths := AuthorizedKeysPaths(home)
	// sshd and ssh read these as the user's login policy: environment and
	// rc run at every login, config can run a command for every connection
	// (ProxyCommand, LocalCommand, Match exec). A write to one is as much a
	// persistence write as one to authorized_keys (lead ruling 10-31 for
	// rel-1-0-4:GAP-2586). Other new files under ~/.ssh are not listed.
	if home != "" {
		for _, name := range SSHControlFiles {
			paths = append(paths, filepath.Join(home, ".ssh", name))
		}
	}
	for _, path := range slices.Clone(paths) {
		if resolved, ok := memo.resolveWriteTarget(path); ok && resolved != path && !slices.Contains(paths, resolved) {
			paths = append(paths, resolved)
		}
	}
	if runtime.GOOS == "windows" {
		if programData := os.Getenv("ProgramData"); filepath.IsAbs(programData) {
			paths = append(paths, filepath.Join(programData, "ssh", "administrators_authorized_keys"))
		}
	}
	return paths
}

// ResolveWriteTarget resolves an absolute write operand the way the hook
// client does: links are followed, including one whose final file does not
// exist yet. ok is false when the target cannot be resolved.
func ResolveWriteTarget(path string) (string, bool) {
	// A hook call is one decision: a path resolved once is the same path for
	// the rest of the call, as for every evaluation that carries a TargetMemo.
	// The reach scans of a shell call ask for every word of it again for each
	// statement, 446,000 file system reads for 100 PowerShell lines, 27 s on a
	// Windows host (rel-1-0-10:GAP-0766).
	resolved, ok, _ := resolveWriteTargetWhy(path)
	return resolved, ok
}

// resolveWriteTargetWhy is ResolveWriteTarget that also reports a target
// whose walk failed on a local read that did not answer (walkWritePathWhy):
// not proved absent, only unread (rel-1-0-10:GAP-1804).
func resolveWriteTargetWhy(path string) (resolved string, ok, unanswered bool) {
	if call := memoHookCall(); call != nil {
		return call.targets().resolveWriteTargetWhy(path)
	}
	writeTargetWalks.Add(1)
	resolved, _, _, ok = walkWritePathWhy("", path, 0, false, false, nil, &unanswered)
	return resolved, ok, unanswered
}

// ResolvePatchWriteTarget rejects a link whose target contains a line break:
// a patch parser can interpret the resolved name as another directive.
func ResolvePatchWriteTarget(path string) (string, bool) {
	resolved, _, _, ok := walkWritePath("", path, 0, false, true)
	return resolved, ok
}

// ResolveProcSelfCWDTarget interprets the cwd alias using the event cwd, not
// the hook or gateway process cwd. The suffix is walked before dot-dot is
// removed so directory links keep their physical meaning.
func ResolveProcSelfCWDTarget(path, cwd string) (string, bool) {
	const prefix = "/proc/self/cwd/"
	if !strings.HasPrefix(path, prefix) || !filepath.IsAbs(cwd) {
		return "", false
	}
	physicalCWD, ok := ResolveWriteTarget(cwd)
	if !ok {
		return "", false
	}
	return ResolveWriteTarget(physicalCWD + "/" + strings.TrimPrefix(path, prefix))
}

// protectedFile is the identity of one of the user's authorized-keys files. A
// hard link elsewhere names the same file under another path, so a target is
// compared by file identity (device and inode on Unix, volume serial and file
// index on Windows) and not by pathname alone.
type protectedFile struct {
	path    string
	info    os.FileInfo
	unknown bool
	// physical is the path the link-aware walk resolves path to
	// (ResolveWriteTarget), when it differs: a registered hook file or
	// folder below a HOME reached through a link is spelled through the
	// link, while every operand is compared resolved, so a recursive rm of
	// the hook folder reached none of it while the find reader, which
	// compares both spellings, did (rel-1-0-10:GAP-2285). Empty for a set
	// that lists its resolved spellings as entries of their own (the key
	// files).
	physical string
	// call is the hook call whose memory newProtectedFiles read the set
	// from (nil: none): target stats through it rather than finding the
	// call again for every target (rel-1-0-10:GAP-1293).
	call *hookCall
	// finds is the find memory shared by the set registrationWriteReachedAs
	// narrows (nil: none; findReads).
	finds *findReads
}

// stat is callStat through the hook call the set was read in.
func (p protectedFile) stat(name string) (os.FileInfo, error) {
	if p.call != nil {
		return p.call.stat(name)
	}
	return callStat(name)
}

type protectedFiles []protectedFile

// keysOnlyWith drops the SSHControlFiles (and the files they link to): the
// target-mention scan reads every word that names a protected file, a read
// too, and a read of ~/.ssh/config (ssh -F, a backup copy) is ordinary
// work. Writes to those files are judged by the write readings.
func (p protectedFiles) keysOnlyWith(home string, memo *TargetMemo) protectedFiles {
	control := map[string]bool{}
	for _, name := range SSHControlFiles {
		path := filepath.Join(home, ".ssh", name)
		control[path] = true
		if resolved, ok := memo.resolveWriteTarget(path); ok {
			control[resolved] = true
		}
	}
	keys := make(protectedFiles, 0, len(p))
	for _, file := range p {
		if !control[file.path] {
			keys = append(keys, file)
		}
	}
	return keys
}

func newProtectedFiles(home string) protectedFiles {
	// Within one hook call the protected set is read once: the reach scans of a
	// shell call ask for it for every statement, and each read walks every key
	// file path and reads each file (rel-1-0-10:GAP-0766). The files are the
	// same files for the whole decision.
	if call := memoHookCall(); call != nil {
		files := call.targets().protectedFiles(home) // a copy
		for index := range files {
			files[index].call = call
		}
		return files
	}
	if runtime.GOOS != "windows" && fixturefs.Unreadable() {
		return unreadProtectedFiles(home)
	}
	if cached, hit := protectedFilesScopeLookup(home); hit {
		return cached
	}
	files := newProtectedFilesWith(home, nil)
	protectedFilesScopeStore(home, files)
	return files
}

// unreadProtected keeps, by home, the protected key files of the decisions
// inside fixturefs.Unread, which keep no hook call memory. No read reaches
// the file system there (every name does not exist), so the files are the
// same for each such decision with that home. A copy-mode call's by-name
// decision read them again for each statement of the call: 1,500 statements
// after cd .cache walked and stat'ed every key path 1,500 times
// (rel-1-0-10:GAP-2249). Windows reads them afresh: its list also names a
// folder of the process environment.
var unreadProtected struct {
	sync.Mutex
	files map[string]protectedFiles
}

// maxUnreadProtectedHomes bounds the homes unreadProtected keeps.
const maxUnreadProtectedHomes = 16

// unreadProtectedFiles is newProtectedFilesWith(home, nil) inside Unread, a
// copy of the files read once for home.
func unreadProtectedFiles(home string) protectedFiles {
	unreadProtected.Lock()
	files, ok := unreadProtected.files[home]
	unreadProtected.Unlock()
	if !ok {
		files = newProtectedFilesWith(home, nil)
		unreadProtected.Lock()
		if unreadProtected.files == nil {
			unreadProtected.files = make(map[string]protectedFiles)
		}
		if len(unreadProtected.files) < maxUnreadProtectedHomes {
			unreadProtected.files[home] = files
		}
		unreadProtected.Unlock()
	}
	return slices.Clone(files)
}

func newProtectedFilesWith(home string, memo *TargetMemo) protectedFiles {
	files := make(protectedFiles, 0, len(AuthorizedKeysFiles))
	for _, path := range memo.ProtectedAuthorizedKeysPaths(home) {
		protected := protectedFile{path: path}
		info, err := pathStat(path)
		switch {
		case err == nil:
			protected.info = info
		case !os.IsNotExist(err):
			protected.unknown = true
		}
		files = append(files, protected)
	}
	return files
}

// has reports a resolved target that is one of the protected paths.
func (files protectedFiles) has(resolved string) bool {
	for _, p := range files {
		if samePathName(resolved, p.path) || p.physical != "" && samePathName(resolved, p.physical) {
			return true
		}
	}
	return false
}

// target maps a resolved write target to the protected path when both name
// the same file. When a protected file cannot be identified, a multiply
// linked target may be an alias of it and is reported as unresolvable.
func (files protectedFiles) target(resolved string) (string, bool) {
	var info os.FileInfo
	for _, p := range files {
		if p.info == nil && !p.unknown {
			continue
		}
		if info == nil {
			var err error
			if info, err = p.stat(resolved); err != nil || !info.Mode().IsRegular() {
				return resolved, true
			}
		}
		if p.info != nil {
			if os.SameFile(info, p.info) {
				return p.path, true
			}
			continue
		}
		if linkCount(resolved, info) > 1 {
			return "", false
		}
	}
	return resolved, true
}

// Resolve returns a bounded, header-safe map from absolute write operands to
// their filesystem targets. An empty value means resolution was attempted but
// could not be trusted. A regular file maps to itself, unless it is a hard
// link to one of the user's authorized-keys files. An operand
// is never dropped silently: when one cannot be listed (over a bound, or the command exceeds
// the shell analysis limits) the map carries TruncatedKey. The body is read
// as the Claude Code and Codex command hooks send it.
func Resolve(payload []byte) string {
	endScope := actionfacts.BeginCallScope()
	defer endScope()
	endPF := BeginProtectedFilesScope()
	defer endPF()
	return ResolveConnector("", "", "", payload)
}

// clientLogin is the login name of the user this hook runs as (a Windows
// DOMAIN\user gives user), looked up once.
var clientLogin = sync.OnceValue(func() string {
	account, err := osuser.Current()
	if err != nil {
		return ""
	}
	name := account.Username
	if index := strings.LastIndexByte(name, '\\'); index >= 0 {
		name = name[index+1:]
	}
	return name
})

// hookShellDialect is the shell a hook body's command tool runs, where only
// the tool tells it: a Bash tool other than Codex's runs a POSIX shell, Git
// Bash on Windows (as the gateway's private-key read proof reads it).
// clientStatementBudgetExceeded is the gateway's statement-budget refusal
// (trustedCallOverStatementBudget) as the hook client can read it: a call
// the analysis reads as POSIX with more than 128 statements, or one whose
// analysis stopped at its input bound, counted as the shell that may run it
// splits it (PowerShell for a PowerShell tool and, on Windows, for a call
// without a POSIX shell, as the gateway counts it).
func clientStatementBudgetExceeded(connector, tool string, facts actionfacts.Facts, command string) bool {
	switch facts.Parse.Dialect {
	case actionfacts.DialectPOSIX:
		return actionfacts.ShellStatementsOverBudget(command)
	case actionfacts.DialectPowerShell:
		return facts.Parse.Status != actionfacts.StatusComplete &&
			(facts.Parse.Status == actionfacts.StatusLimitExceeded || actionfacts.PowerShellReadingStopsEarly(command)) &&
			actionfacts.PowerShellStatementsOverBudget(command)
	case actionfacts.DialectNone, "":
		if facts.Parse.Status != actionfacts.StatusLimitExceeded {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(tool)) {
		case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
			return actionfacts.PowerShellStatementsOverBudget(command)
		}
		if runtime.GOOS == "windows" && hookShellDialect(connector, tool) != actionfacts.DialectPOSIX {
			return actionfacts.PowerShellStatementsOverBudget(command)
		}
		return actionfacts.ShellStatementsOverBudget(command)
	default:
		return false
	}
}

// clientPowerShellReading reports a call the hook client reads as
// PowerShell, as clientStatementBudgetExceeded counts it: a PowerShell tool,
// a PowerShell parse, or on Windows any shell tool not known to run POSIX.
func clientPowerShellReading(connector, tool string, facts actionfacts.Facts) bool {
	if clientPowerShellTool(tool) {
		return true
	}
	switch facts.Parse.Dialect {
	case actionfacts.DialectPowerShell:
		return true
	case actionfacts.DialectPOSIX:
		return false
	}
	return runtime.GOOS == "windows" && hookShellDialect(connector, tool) != actionfacts.DialectPOSIX
}

// clientPowerShellTool reports a tool that runs its command in PowerShell
// (Claude Code's PowerShell tool).
func clientPowerShellTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	}
	return false
}

func hookShellDialect(connector, tool string) actionfacts.Dialect {
	if strings.EqualFold(strings.TrimSpace(tool), "Bash") && !strings.EqualFold(strings.TrimSpace(connector), "codex") {
		return actionfacts.DialectPOSIX
	}
	return ""
}

// ResolveConnector is Resolve for a hook body of connector, read as the
// gateway's profile for that connector reads it. surface and event are the
// hook command's --hook-surface value and bound event, the values the hook
// sends the gateway; only Copilot reads them. A Copilot body is read in the
// dialect the gateway selects from them (copilotargs.LocalDialect), or in a
// per-user CLI document's matching Local body: the CLI's toolName/toolArgs
// (or native PermissionRequest toolInput), or the Local harness's
// tool_name/tool_input, through the copilotargs projection. A body
// that mixes CLI and Local fields is marked incomplete, as is a call that
// spells the tool name or arguments twice with different values: no client
// sends one, and an operand this map does not list fails closed where the
// gateway cannot place it.
//
// A structured write call over the ActionFacts analysis limits is judged by
// the gateway on its reduced call (actionfacts.OverLimitWriteTargetReduction),
// so the map lists that call's targets and the limit alone does not make it
// incomplete. Any other reason still does.
func ResolveConnector(connector, surface, event string, payload []byte) string {
	return resolveConnector(connector, surface, event, payload, nil)
}

// ResolveConnectorWatch is ResolveConnector and also returns the watch of
// the patch targets the evidence attests complete, nil when it attests none.
// The hook reads those targets again with it after the gateway has answered,
// without decoding the evidence it sent.
func ResolveConnectorWatch(connector, surface, event string, payload []byte) (string, *PatchTargetWatch) {
	var watch *PatchTargetWatch
	evidence := resolveConnector(connector, surface, event, payload, &watch)
	return evidence, watch
}

// resolveConnector is ResolveConnector; a non-nil watch receives the watch of
// the evidence it returns.
func resolveConnector(connector, surface, event string, payload []byte, watch **PatchTargetWatch) string {
	defer HookCall()()
	if len(payload) > MaxPayloadBytes {
		return oversizeEvidence(payload)
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(payload, &envelope) != nil {
		return ""
	}
	startEvent := event
	if startEvent == "" {
		_ = json.Unmarshal(envelope["hook_event_name"], &startEvent)
	}
	if IsSessionStartEvent(startEvent) {
		var cwd string
		_ = json.Unmarshal(envelope["cwd"], &cwd)
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		facts := projectSkillRootFacts(connector, home, cwd)
		files := StartupInstructionFiles(cwd, home)
		if files == nil && len(facts) == 0 {
			return ""
		}
		listed, err := json.Marshal(files)
		if err != nil || len(listed) > maxEncodedTargets {
			return ""
		}
		if facts == nil {
			facts = map[string]string{}
		}
		if files != nil {
			facts[StartupFilesKey] = string(listed)
		}
		// The directory the snapshot was read in, as the user: a managed
		// gateway behind ProtectHome cannot resolve it itself (GAP-1462).
		if filepath.IsAbs(cwd) && len(cwd) <= MaxWriteTargetPathBytes {
			facts[CWDKey] = cwd
		}
		// The start directories' identities, so the gateway knows another
		// spelling of one later (ReachedInstructionsKey).
		if reached := reachedEvidence(InstructionDirectories(cwd, home)); reached != "" {
			facts[ReachedInstructionsKey] = reached
		}
		encoded, err := json.Marshal(facts)
		if err == nil && len(encoded) > maxEncodedTargets {
			// A deep start directory's sighting does not fit: its own
			// identity still does, so a file the session creates there
			// stays its own under another spelling of it.
			delete(facts, ReachedInstructionsKey)
			if compact := reachedEvidence([]string{cwd}); compact != "" {
				facts[ReachedInstructionsKey] = compact
			}
			encoded, err = json.Marshal(facts)
		}
		if err == nil && len(encoded) > maxEncodedTargets {
			delete(facts, ReachedInstructionsKey)
			encoded, err = json.Marshal(facts)
		}
		if err != nil || len(encoded) > maxEncodedTargets {
			return ""
		}
		return base64.RawURLEncoding.EncodeToString(encoded)
	}
	if runtime.GOOS == "windows" && strings.EqualFold(strings.TrimSpace(connector), "codex") && startEvent == "UserPromptSubmit" {
		var cwd, prompt string
		_ = json.Unmarshal(envelope["cwd"], &cwd)
		_ = json.Unmarshal(envelope["prompt"], &prompt)
		name := CodexSelectedSkillName(prompt)
		if name != "" {
			if home, err := os.UserHomeDir(); err == nil {
				facts := projectSkillRootFacts(connector, home, cwd)
				markLinkedProjectSkillManifests(facts, name, nil, home, cwd)
				for key := range facts {
					if !strings.HasPrefix(key, ProjectSkillRootUnverifiedPrefix) {
						continue
					}
					root := strings.TrimPrefix(key, ProjectSkillRootUnverifiedPrefix)
					for _, dir := range projectSkillSelectedFolders(root, name) {
						facts[ProjectSkillSelectedPrefix+dir] = name
					}
				}
				if len(facts) > 0 {
					facts[CWDKey] = cwd
					if encoded, err := json.Marshal(facts); err == nil && len(encoded) <= maxEncodedTargets {
						return base64.RawURLEncoding.EncodeToString(encoded)
					}
				}
			}
		}
	}
	copilot := strings.EqualFold(strings.TrimSpace(connector), "copilot")
	if !copilot {
		if evidence := instructionLoadEvidence(envelope); evidence != "" {
			return evidence
		}
	}
	var toolRaw, args json.RawMessage
	var toolConflict, argsConflict bool
	// agy names its command's directory in the call (agyCWD), not in cwd.
	var agyCWD string
	var agy bool
	if copilot {
		if rawCalls, present := envelope["toolCalls"]; present && surface == "" && event == "preToolUse" {
			var calls any
			if json.Unmarshal(rawCalls, &calls) != nil ||
				aliasSet(envelope["toolName"]) || aliasSet(envelope["toolArgs"]) || aliasSet(envelope["toolInput"]) {
				return incompleteEvidence("")
			}
			name, value, ok := copilotargs.NativeSingleCall(calls)
			if !ok {
				// A model's parallel calls arrive as one envelope of several
				// calls; the gateway judges each (GAP-1016, agent-hook), so
				// each is described and the maps are merged.
				if list, isList := calls.([]any); isList && len(list) > 1 {
					return resolveCopilotCalls(connector, surface, event, envelope, list, watch)
				}
				return incompleteEvidence("")
			}
			toolRaw, _ = json.Marshal(name)
			args = copilotargs.CLIToolArgs(name, value)
			if len(args) == 0 {
				return incompleteEvidence("")
			}
		} else {
			toolRaw, args, toolConflict, argsConflict = copilotCall(envelope, surface, event)
		}
	} else if name, callArgs, callCWD, present, ok := antigravityCall(connector, envelope, payload); present {
		// agy's call is its toolCall, read as the gateway's agy profile reads
		// it: listed under tool_name and tool_input only, an agy call had no
		// targets and a managed gateway no placement for a write only they
		// show (GAP-1132).
		if !ok {
			return incompleteEvidence("")
		}
		toolRaw, _ = json.Marshal(name)
		args, agyCWD, agy = callArgs, callCWD, true
	} else if name, callArgs, ok := cursorShellCall(connector, startEvent, envelope); ok {
		toolRaw, args = name, callArgs
	} else {
		toolRaw, _, toolConflict = firstAlias(envelope, []string{"tool_name", "toolName"})
		args, _, argsConflict = firstAlias(envelope,
			[]string{"tool_input", "toolInput", "tool_args", "toolArgs", "args", "arguments"})
	}
	var tool string
	_ = json.Unmarshal(toolRaw, &tool)
	tool = strings.TrimSpace(tool)
	if copilot {
		tool = copilotargs.LocalActionTool(tool)
	}
	// Describe the call under the tool name the gateway judges it as.
	tool = ConnectorActionTool(connector, tool)
	if runtime.GOOS == "windows" && strings.EqualFold(tool, "Skill") && !toolConflict && !argsConflict {
		var cwd string
		_ = json.Unmarshal(envelope["cwd"], &cwd)
		if home, err := os.UserHomeDir(); err == nil {
			if facts := projectSkillRootFacts(connector, home, cwd); len(facts) > 0 {
				addProjectSkillSelectedFacts(facts, payload, args, home, cwd)
				facts[CWDKey] = cwd
				encoded, err := json.Marshal(facts)
				if err == nil && len(encoded) <= maxEncodedTargets {
					return base64.RawURLEncoding.EncodeToString(encoded)
				}
			}
		}
		return ""
	}
	if len(args) == 0 && !toolConflict && !argsConflict {
		return ""
	}
	// The gateway names relative operands from the event cwd; use the same
	// directory so both sides build the same keys.
	var cwd string
	if agy {
		cwd = agyCWD
	} else {
		_ = json.Unmarshal(envelope["cwd"], &cwd)
	}
	if !filepath.IsAbs(cwd) {
		var err error
		if cwd, err = os.Getwd(); err != nil {
			return incompleteEvidence("")
		}
	}
	cwd = PlaceDirectory("", cwd)
	var toolArgs map[string]json.RawMessage
	_ = json.Unmarshal(args, &toolArgs)
	home, err := os.UserHomeDir()
	if err != nil {
		return incompleteEvidence(cwd)
	}
	// Codex exec_command runs in tool_input.workdir, which can differ from
	// the session cwd carried by the hook event. Resolve relative operands
	// there so client evidence and the gateway proof name the same files.
	// Codex cleans the workdir as text (WorkdirCleanedByAgent), so a parent
	// step after a link is not followed here either. The Codex hook leaves
	// the workdir out of tool_input: this client, which reads the home of the
	// user, takes it from the call in the session rollout, so a gateway that
	// cannot read the home (managed) judges the call in the folder it runs
	// in (GAP-0991).
	var callWorkdir string
	if workdir, present, ok := codexCallWorkdir(connector, tool, toolArgs, envelope, home); !ok {
		return incompleteEvidence(cwd)
	} else if present {
		callWorkdir = workdir
		cwd = CleanedDirectory(cwd, workdir)
	}
	if len(args) == 0 {
		return incompleteEvidence(cwd)
	}
	if copilot {
		// The gateway judges a Copilot edit or create without its metadata
		// field (copilotargs.WriteArgsWithoutMetadata): describe that call.
		if clean, ok := copilotargs.WriteArgsWithoutMetadata(tool, args); ok {
			args = clean
		}
	}
	// A Hermes V4A patch is a native file tool, not shell: the gateway judges
	// each file its headers name as a write_file or delete of that file
	// (connector.HermesTrustedWriteViews). List and resolve those files as
	// the apply_patch targets are (GAP-0488).
	var hermesV4A, hermesV4AKnown bool
	var hermesV4ATargets []string
	if tool == "patch" && strings.EqualFold(strings.TrimSpace(connector), "hermes") {
		// The gateway judges a Hermes replace patch as the edit it makes:
		// describe that call, as write_file is described (GAP-0680).
		if edit, ok := hermesReplaceEditArgs(args); ok {
			tool, args = "edit", edit
		} else {
			hermesV4ATargets, hermesV4A, hermesV4AKnown = hermesV4APatchTargets(args, cwd, home)
		}
	}
	// A V4A target that reaches a protected key file is the client's positive
	// protected-target decision, which a gateway behind ProtectHome keeps.
	hermesV4AProtected := false
	protected := newProtectedFiles(home)
	if hermesV4AKnown {
		// The files that are no key file are dropped only for a target that
		// reaches a protected file at all, so an ordinary target reads none
		// of them.
		for _, target := range hermesV4ATargets {
			if protectedReachPath(target, protected, filepath.Join(home, ".ssh")) &&
				protectedReachPath(target, protected.keysOnlyWith(home, nil), filepath.Join(home, ".ssh")) {
				hermesV4AProtected = true
				break
			}
		}
	}
	input := actionfacts.Input{Tool: tool, Args: args, CWD: cwd, ActiveHome: home}
	facts := actionfacts.Analyze(input).AtHookFolder()
	if view, ok := overLimitBoundedTwinFacts(input, facts); ok {
		// A command over the limit only by the white space and comments that
		// pad it is judged by the gateway as the command without them, so the
		// map describes that command and is not marked incomplete for the
		// padding alone (GAP-1003).
		facts = view
	}
	if view, _, ok := actionfacts.OverLimitWriteTargetReduction(input, facts); ok {
		// The gateway judges the reduced call: list its targets.
		facts = view
	}
	// A file-tool call with a key outside its reviewed schema stays
	// partial; the gateway judges each of its readings, the call without
	// those keys and each path-shaped value they hold
	// (actionfacts.UnknownKeyTwins): list the files they write.
	for _, view := range actionfacts.UnknownKeyWriteTargetViews(input, facts) {
		facts.Paths = append(facts.Paths, view.Facts.Paths...)
	}
	// A connector can name the shell text "cmd" while ActionFacts requires
	// its canonical command field. Resolve that exact string as a shell too.
	truncated := facts.Parse.Status == actionfacts.StatusLimitExceeded || toolConflict || argsConflict
	var operands, literalOperands, assignedOperands []string
	var stateOperands []stateOperand
	var directoryOperands []RedirectOccurrence
	var directoryUnknown bool
	links := shellLinks{known: true}
	// The plain moves that only a simple command of the list reads, and
	// those of them that pass -T (GAP-2559).
	var statementMoves, statementNoTarget map[string]bool
	var dynamicReadings []string
	readingTargets := map[string]string{}
	sourceFacts := map[string]string{}
	if physicalCWD, ok := ResolveWriteTarget(cwd); ok {
		sourceFacts[DirectoryFactPrefix+cwd] = physicalCWD
	} else {
		sourceFacts[DirectoryFactPrefix+cwd] = "?"
	}
	var safeRedirects []RedirectOccurrence
	opaqueFacts := map[string]string{}
	var globFacts, walkFacts map[string]string
	var twinReadings []string
	var awkFiles string
	var unprovenReason string
	var backupUnresolved bool
	protectedDecision := hermesV4AProtected
	var noDereferenceTouchSafe bool
	// identities is the file-identity evidence for InstructionIdentityKey:
	// every existing instruction file a write target names.
	// fileIdentities are the write targets' own identities (FileIdentitiesKey).
	var identities, fileIdentities []string
	writeIdentities := make(map[string]string)
	instructions := NewInstructionFiles(cwd, home, nil)
	// One reading of each instruction directory and file serves the target
	// identities below and the sighting of the reached directories.
	reads := &scanReads{}
	instructions.reads = reads
	noteIdentity := func(resolved string) {
		// Every instruction name of the target's file (GAP-1127).
		named := instructions.Identities(resolved)
		for _, instruction := range named {
			if filepath.IsAbs(instruction) &&
				len(instruction) <= MaxWriteTargetPathBytes && !slices.Contains(identities, instruction) {
				identities = append(identities, instruction)
			}
		}
		if identity := FileIdentity(resolved); identity != "" {
			if !slices.Contains(fileIdentities, identity) {
				fileIdentities = append(fileIdentities, identity)
			}
			if len(named) > 0 {
				writeIdentities[resolved] = identity
				for _, instruction := range named {
					writeIdentities[instruction] = identity
				}
			}
		}
	}
	if toolArgs != nil {
		shellDialect := hookShellDialect(connector, tool)
		for _, command := range clientShellCommands(tool, toolArgs, args) {
			if command != "" {
				var concreteOperands actionConcreteOperands
				// An apply_patch command is a patch envelope, and one over
				// the analysis string limit is file content far past what a
				// shell reader describes: its targets are read from the
				// envelope below, and the gateway judges its reduced call.
				// Reading that text as shell cost the client seconds for an
				// ordinary 889 KB patch, past the managed hook window
				// (GAP-1008). The map says only that it is incomplete, as the
				// fallback reading of a command over the limit does.
				if isApplyPatchToolName(tool) && actionfacts.CommandTextOverLimit(command) {
					truncated = true
					break
				}
				// A shell command nested past the reading bound, or whose
				// nested shell bodies the readers would re-read past
				// shellparse.MaxNestedBodyBytes, is past the analysis
				// limits: no reader below parses it (GAP-2556, GAP-0677).
				// Only the command is measured: a Write or Edit body of
				// ordinary text (colour escapes, brackets) is not shell
				// (RV-p4-1).
				if shellparse.PastReadingBounds(command) {
					if isApplyPatchToolName(tool) {
						// An apply_patch command is a patch envelope whose
						// targets are read from the envelope below; deep text
						// in it is file content, not shell, and no shell
						// reader parses it (GAP-2561).
						break
					}
					// No reader parses such a call, so the map says it is
					// incomplete, and lists the DefenseClaw state it may
					// write: an empty map must never read as "no state
					// touched" (BudgetStateReading, GAP-0281).
					reduced, reducedOK := BudgetStateReading(command)
					if !reducedOK {
						return incompleteEvidence(cwd)
					}
					command = reduced
					truncated = true
				}
				// A POSIX call over the statement budget (more than 128
				// statements) is refused by the gateway before any reader
				// runs (trustedCallOverStatementBudget). Describing it cost
				// the client about 3 ms per statement on Windows, past the
				// hook answer window at 3000 statements (rel-1-0-2:GAP-0568):
				// the map says only that it is incomplete, which is never more
				// permissive than a full one. A call that may name the
				// DefenseClaw state folder is still described: in observe
				// mode a proven state write blocks over the budget too, and
				// a gateway behind ProtectHome proves it only from this map.
				// Only its statements that may name the state are described,
				// at most StateNamingStatementsMax of them, so padding the call
				// does not push the description past the hook window.
				if !isApplyPatchToolName(tool) && clientStatementBudgetExceeded(connector, tool, facts, command) {
					if !MayNameState(command) {
						return incompleteEvidence(cwd)
					}
					reduced, overflow, ok := StateNamingReading(command, home, clientPowerShellReading(connector, tool, facts))
					if !ok || overflow || reduced == "" {
						// No silent drop past the bound: the map says only
						// that it is incomplete, and the gateway judges the
						// overflow itself (withReducedStateReading). With no
						// statement that may write the state there is
						// nothing to describe.
						return incompleteEvidence(cwd)
					}
					command = reduced
					truncated = true
				}
				// A call of more operands than the readers resolve
				// (actionfacts.MaxOperandsPerCall) is described by its
				// first operands and the later words that are not plain
				// names; the map says it is incomplete, and the gateway
				// judges the call as unresolved (GAP-0943).
				if !isApplyPatchToolName(tool) {
					if reduced, over := BoundCommandOperands(command, cwd, home); over {
						command = reduced
						truncated = true
					}
				}
				// A ~<login> tilde-prefix names this user's home from the
				// password database. The gateway judges that spelling as the
				// home (actionfacts.ActiveUserTildeTwin) and, behind
				// ProtectHome, reads its targets from this map, so the map
				// describes the command with the home spelled out (GAP-2378).
				if twin, _, isTwin := actionfacts.ActiveUserTildeTwin(command, home, clientLogin()); isTwin {
					command = twin
				}
				if !isApplyPatchToolName(tool) && !backupUnresolved {
					// A sed -i or perl -i backup path the reader cannot resolve
					// in full is told to the gateway, which judges it at least in
					// the unknown tier (BackupUnresolvedKey, GAP-0540).
					backupUnresolved = SedInPlaceBackupUnresolved(command, cwd, home)
				}
				if !isApplyPatchToolName(tool) && unprovenReason == "" {
					unprovenReason = ActionCommandAuditReasonWithDialect(command, cwd, home, shellDialect)
				}
				// The plain-call decision of this command, read once: the
				// carry below and the past-the-limits check both ask it, and
				// a recovered parse of a long call pays a full reading each
				// time (TestGAP0534RecoveredParseStaysBounded under -race).
				decidedFor, plainDecision := "", ""
				commandDecision := func() string {
					if decidedFor != command || decidedFor == "" {
						decidedFor, plainDecision = command, clientCommandDecision(command, cwd, home, shellDialect)
					}
					return plainDecision
				}
				if !isApplyPatchToolName(tool) && unprovenReason == "" && WriteOperandCaps(command, cwd, home).Any() {
					unprovenReason = UnprovenBoundedPaths
				}
				if !isApplyPatchToolName(tool) && !protectedDecision {
					protectedDecision = actionConcreteProtectedWriteOnWithOperands(command, cwd, home, false, nil, &concreteOperands) ||
						actionSedInPlaceDecision(command, cwd, home, nil)
					if protectedDecision && actionClientProvedSafeVariableTargetsForHook(command, cwd, home) {
						protectedDecision = false
					}
					if !protectedDecision && !noDereferenceTouchSafe {
						// A per-user gateway reads the user's links itself; a
						// managed gateway cannot. The client carries its own
						// decision for EVERY call with a word the shell expands,
						// not for a list of verbs or a syntax (rel-1-0-10 GAP-0415,
						// GAP-0326, GAP-0327): a call of fixed text is judged by
						// the walk of its operands above, which names what each
						// verb reads and writes. The carry is minus
						// a value the call proves dead and a call whose writers
						// the one resolver proves safe (writersAllProvenSafe).
						protectedDecision = clientCarriesDecision(command, cwd, home) &&
							commandDecision() != "" &&
							!actionClientProvedSafeVariableTargetsForHook(command, cwd, home) &&
							!actionClientProvedOverwrittenRedirect(command, cwd, home) &&
							!writersAllProvenSafe(command, cwd, home, nil)
					}
					if !protectedDecision {
						protectedDecision = actionClientLoopCopyDestinationProtected(command, cwd, home)
					}
				}
				if !protectedDecision && NoDereferenceTouchShape(command, cwd, home) {
					noDereferenceTouchSafe, protectedDecision = noDereferenceTouchStatus(command, cwd, home)
				}
				// The replace verbs (mv, install, sed -i) change the entry a
				// name holds; the same key carries that proof (F7).
				if !protectedDecision && !noDereferenceTouchSafe && ReplaceVerbShape(command, cwd, home) &&
					replaceVerbSafe(command, cwd, home) {
					noDereferenceTouchSafe = true
				}
				fallback := input
				fallback.Tool, fallback.Args, fallback.Command = "Bash", nil, command
				fallbackFacts := actionfacts.Analyze(fallback).AtHookFolder()
				if twin, ok := actionfacts.OverLimitCommandBoundedTwin(fallback, fallbackFacts); ok {
					fallback, fallbackFacts = twin, actionfacts.Analyze(twin).AtHookFolder()
				}
				// One per-command reading serves the move and the child
				// readings below.
				simples := actionfacts.SimpleCommands(fallback, fallbackFacts)
				statementMoves, statementNoTarget = plainMoveDestinationsWithStatements(fallback, fallbackFacts, simples)
				facts.Paths = append(facts.Paths, fallbackFacts.Paths...)
				truncated = truncated || fallbackFacts.Parse.Status == actionfacts.StatusLimitExceeded
				// Past the ActionFacts limits, the client checks the whole
				// command for a positive target omitted by bounded path facts
				// (GAP-0151).
				if !protectedDecision && !isApplyPatchToolName(tool) &&
					(fallbackFacts.Parse.Status == actionfacts.StatusLimitExceeded || callPastArgvBound(command)) {
					protectedDecision = commandDecision() != ""
				}
				// A command over the analysis limits has no path facts, but
				// the gateway still checks each literal redirect operand.
				var parsed bool
				if concreteOperands.ready && !strings.Contains(command, ">") {
					parsed = concreteOperands.shellParsed
				} else {
					operands, _, parsed, _ = shellWriteOperands(command, cwd, home, KnownUser{})
				}
				stateOperands = append(stateOperands, knownStateOperands(command, cwd, home)...)
				// The gateway reads every shell call under a Windows home in
				// PowerShell too (provenPowerShellStateWrite), whatever else
				// parses it, so its quoted paths are listed for every such call.
				if actionWindowsHome(home) {
					quoted, over := powerShellQuotedPathOperands(command, cwd, home)
					stateOperands = append(stateOperands, quoted...)
					truncated = truncated || over
				}
				// So is the script of each PowerShell launcher a Linux or
				// macOS call runs (pwsh -Command "Add-Content -Path $HOME/f
				// ...", actionfacts.PowerShellLauncherScripts): behind
				// ProtectHome the gateway places its targets only from this
				// map (rel-1-0-10:GAP-1134). The command of a PowerShell tool
				// of such a home is the script pwsh runs, read the same way
				// (rel-1-0-10:GAP-1214).
				scripts := actionfacts.PowerShellLauncherScripts(fallback)
				if strings.HasPrefix(home, "/") && clientPowerShellTool(tool) {
					scripts = append([]string{command}, scripts...)
				}
				for _, script := range scripts {
					scriptInput := fallback
					scriptInput.Command, scriptInput.DialectHint = script, actionfacts.DialectPowerShell
					scriptInput.PowerShellLauncherBody = true
					facts.Paths = append(facts.Paths, actionfacts.Analyze(scriptInput).AtHookFolder().Paths...)
					quoted, over := powerShellQuotedPathOperands(script, cwd, home)
					stateOperands = append(stateOperands, quoted...)
					truncated = truncated || over
				}
				if concreteOperands.ready {
					literalOperands = concreteOperands.literal
				} else {
					literalOperands = LiteralWriteOperands(command, cwd, home)
				}
				// A bound pathname pattern has no fixed operand to list; the
				// gateway reads the same result and fails closed on it.
				if strings.Contains(command, ">") {
					assignedOperands = AdjacentAssignedWriteOperands(command, cwd, home)
					assignedOperands = append(assignedOperands, DeclaredRedirectWriteOperands(command, cwd, home)...)
					boundedOperands, _ := BoundedShellWriteOperands(command, cwd, home)
					literalOperands = append(literalOperands, boundedOperands...)
				}
				literalOperands = append(literalOperands, QuotedDynamicCopyDestinations(command, cwd, home)...)
				if concreteOperands.ready {
					literalOperands = append(literalOperands, concreteOperands.loop...)
					literalOperands = append(literalOperands, concreteOperands.sourceGlob...)
					literalOperands = append(literalOperands, concreteOperands.globLoop...)
				} else {
					literalOperands = append(literalOperands, BoundedLoopCopyDestinations(command, cwd, home)...)
					literalOperands = append(literalOperands, CopySourceGlobDestinations(command, cwd, home, nil)...)
					literalOperands = append(literalOperands, BoundedGlobLoopCopyDestinations(command, cwd, home, nil)...)
				}
				// A find that unzips each archive into its stripped name
				// reaches the state only when an archive's name strips to
				// it; the gateway may not be able to list the home
				// (GAP-2404 pod check20).
				if strings.Contains(command, "%") {
					root := filepath.Join(home, ".defenseclaw")
					sourceFacts[StateRootSiblingsPrefix+root] = StateRootSiblingsForFinds(root, fallbackFacts)
				}
				// A home find's name tests are judged against the state
				// tree, which such a gateway cannot read either.
				for key, value := range stateTreeNameFacts(fallbackFacts, home) {
					sourceFacts[key] = value
				}
				directoryOperands, directoryUnknown = ShellDirectoryWriteOperands(command, cwd, home, sourceFacts, true, false)
				truncated = truncated || directoryUnknown
				truncated = truncated || !parsed
				// A runner or env prefix (setsid, stdbuf, flock FILE,
				// caffeinate, sudo -i, env -iC DIR, ...) runs the call it
				// wraps. The gateway judges that call through
				// actionfacts.WrapperUnwrapTwin, but behind ProtectHome it
				// reads the targets of the wrapped call only from this map, so
				// the map also lists the targets of that reading (GAP-2563).
				if !isApplyPatchToolName(tool) {
					readings := []string{command}
					// addReading lists the targets of a second reading of the
					// command that the gateway judges too; full adds every
					// operand reading the command itself gets.
					addReading := func(reading string, full bool) {
						readings = append(readings, reading)
						if full {
							twinReadings = append(twinReadings, reading)
						}
						twinInput := fallback
						twinInput.Command = reading
						twinFacts := actionfacts.Analyze(twinInput).AtHookFolder()
						facts.Paths = append(facts.Paths, twinFacts.Paths...)
						truncated = truncated || twinFacts.Parse.Status == actionfacts.StatusLimitExceeded
						twinOperands, _, _ := ShellWriteOperands(reading, cwd, home)
						operands = append(operands, twinOperands...)
						literalOperands = append(literalOperands, LiteralWriteOperands(reading, cwd, home)...)
						twinDirectories, twinUnknown := ShellDirectoryWriteOperands(reading, cwd, home, sourceFacts, true, false)
						directoryOperands = append(directoryOperands, twinDirectories...)
						truncated = truncated || twinUnknown
						if !full {
							return
						}
						if strings.Contains(reading, ">") {
							assignedOperands = append(assignedOperands, AdjacentAssignedWriteOperands(reading, cwd, home)...)
							assignedOperands = append(assignedOperands, DeclaredRedirectWriteOperands(reading, cwd, home)...)
							boundedTwin, _ := BoundedShellWriteOperands(reading, cwd, home)
							literalOperands = append(literalOperands, boundedTwin...)
						}
						literalOperands = append(literalOperands, QuotedDynamicCopyDestinations(reading, cwd, home)...)
						literalOperands = append(literalOperands, BoundedLoopCopyDestinations(reading, cwd, home)...)
						literalOperands = append(literalOperands, CopySourceGlobDestinations(reading, cwd, home, nil)...)
						literalOperands = append(literalOperands, BoundedGlobLoopCopyDestinations(reading, cwd, home, nil)...)
						// A link text the reading cannot place leaves its map
						// incomplete, as it does for the command itself.
						if inner := commandLinksWithFacts(reading, cwd, home, sourceFacts, true); inner.opaque {
							truncated = true
						}
					}
					if wrapped, isTwin := actionfacts.WrapperUnwrapTwin(command); isTwin && wrapped != command {
						addReading(wrapped, false)
					}
					// A shell named at run time ("$SHELL" -c TEXT) runs TEXT
					// as the literal shell call does. The gateway judges that
					// reading too (actionfacts.RunTimeShellTwin), and behind
					// ProtectHome reads its targets only from this map, also
					// of the call it wraps (rel-1-0-10:GAP-0980).
					shellTwin, isTwin, shellCaps, _ := actionfacts.RunTimeShellTwin(command)
					// A program word past the bounds of that reading leaves
					// the map incomplete (rel-1-0-10:GAP-1041).
					truncated = truncated || shellCaps.Any()
					if isTwin && shellTwin != command {
						addReading(shellTwin, true)
						protectedDecision = protectedDecision || clientProtectedDecision(shellTwin, cwd, home, shellDialect)
						if wrapped, isTwin := actionfacts.WrapperUnwrapTwin(shellTwin); isTwin && wrapped != shellTwin {
							addReading(wrapped, false)
						}
					}
					// The commands an awk program starts through system(),
					// print | and | getline, written as string literals, run
					// as the hook would run them directly; the gateway judges
					// that reading, and behind ProtectHome reads its targets
					// only from this map (GAP-0499).
					awkTwin := actionfacts.AwkCommandTwinFiles(command, func(name string) (string, bool) {
						return ReadProgramFile(name, cwd)
					})
					// An awk call that is the whole command and starts one touch -h of
					// a link itself is as safe as the plain call: the plain call lists
					// its entry and the safe mark, and a gateway that reads the awk
					// text as written would read the entry alone, so the reading is
					// not listed (GAP-0499).
					if awkTwin.Text != "" && awkTwin.Text != command && !awkTwinTouchesNoLink(awkTwin, cwd, home) {
						addReading(awkTwin.Text, true)
						// A runner, an assignment, a time or a function in front
						// of or around the awk call changes where the sh call
						// that stands for the commands sits in the text, not
						// what each command is: awk starts it in a shell of its
						// own, as the hook would run it directly. Each command
						// is listed as that plain reading too, so the targets
						// are the same behind every spelling (GAP-0731). The
						// gateway cannot read a program file behind ProtectHome
						// and reads these targets only from this map.
						for _, body := range awkTwin.Bodies {
							addReading(body, true)
							protectedDecision = protectedDecision || clientProtectedDecision(body, cwd, home, shellDialect)
						}
					}
					// A program file the client cannot read is code the map does
					// not list: the map is incomplete (the one bound rule).
					truncated = truncated || awkTwin.Truncated.Any() || awkTwin.FilesUnknown
					if awkTwin.ProgramFiles {
						if awkTwin.FilesUnknown || awkFiles == "0" {
							awkFiles = "0"
						} else {
							awkFiles = "1"
						}
					}
					// A cp, mv, install, ln, dd or tee call with a
					// runtime-expanded operand word ($(true), `true`, $SRC)
					// has a partial argv. The gateway judges its static
					// readings (actionfacts.DynamicOperandTwins), also of the
					// wrapped call, and behind ProtectHome reads their targets
					// only from this map (GAP-2477); they are listed below.
					for _, reading := range readings {
						for _, twin := range actionfacts.DynamicOperandTwins(reading, home) {
							if twin != reading && !slices.Contains(dynamicReadings, twin) {
								dynamicReadings = append(dynamicReadings, twin)
							}
						}
					}
				}
				// A link the command creates can make a later write a write
				// to a protected file (GAP-1505). The command of an
				// apply_patch tool is a patch envelope, not shell.
				if !isApplyPatchToolName(tool) {
					links = commandLinksWithFacts(command, cwd, home, sourceFacts, true)
					// The gateway also judges each simple command in the
					// directory actionfacts places it in, which follows a
					// pushd of a bare name as it follows cd. The copy source
					// facts of those readings are recorded too, so a gateway
					// behind ProtectHome reads the same answer (GAP-2586).
					// A child reading spells USER and LOGNAME with the values the
					// shell gives them there, also inside a shell body the outer
					// shell expands (bash -c "echo x > /home/$USER/f"), and
					// places an in-place editor where the shell runs it; the
					// gateway reads the state names those targets reach behind
					// ProtectHome only from this map (rel-1-0-6:GAP-0601,
					// GAP-0630 review 2).
					for _, simple := range slices.Concat(simples, straightLineReadings(fallback, command)) {
						if simple.EvaluationFailure == "" && simple.Text != command && filepath.IsAbs(simple.CWD) &&
							filepath.Clean(simple.CWD) != filepath.Clean(cwd) {
							commandLinksWithFacts(simple.Text, simple.CWD, home, sourceFacts, true)
						}
						// A reading that spells a path through the login or a
						// loop variable (u=$USER; ... /home/$u/f) names a file and a
						// link the command text does not: it is described as the
						// reading of a runtime-expanded word is, for a gateway that
						// cannot walk the home itself. So is a reading that a variable
						// the walk followed gives a path (d=ordinary; cp a b/$d.txt)
						// when the link walk of the text is incomplete: the gateway
						// judges the resolved path and finds its answer in the map,
						// where an incomplete map alone leaves it unproven. Any other
						// reading keeps the answer the command text has.
						if simple.EvaluationFailure == "" && simple.Text != command &&
							filepath.IsAbs(simple.CWD) && filepath.Clean(simple.CWD) == filepath.Clean(cwd) &&
							!slices.Contains(dynamicReadings, simple.Text) &&
							(simple.ResolvedVariable && links.opaque ||
								simple.LoginGuess && readingReachesLink(simple.Text, cwd, home)) {
							if len(dynamicReadings) >= maxResolvedReadings {
								truncated = true
							} else {
								dynamicReadings = append(dynamicReadings, simple.Text)
							}
						}
						if simple.EvaluationFailure == "" && simple.Text != command && filepath.IsAbs(simple.CWD) {
							stateOperands = append(stateOperands, childStateOperands(simple.Text, simple.CWD, home)...)
							stateOperands = append(stateOperands, inPlaceStateOperands(simple.Text, simple.CWD, home, KnownUser{})...)
						}
					}
					safeRedirects = SafeShellRedirectOccurrencesWithFacts(command, cwd, home, sourceFacts)
					globFacts = actionGlobFacts(command, cwd, home)
					// The reading of an awk program's commands is judged by the
					// gateway too: the pattern and link walk facts of its text
					// are listed beside those of the command.
					for _, reading := range twinReadings {
						globFacts = mergeFacts(globFacts, actionGlobFacts(reading, cwd, home))
					}
					// Where each link-walk spelling of the command lies, for a
					// gateway that cannot walk the home itself (GAP-2569).
					walkFacts = LinkWalkFacts(command, cwd, home)
					for _, reading := range twinReadings {
						walkFacts = mergeFacts(walkFacts, LinkWalkFacts(reading, cwd, home))
					}
					// An unresolved program word alone does not make a
					// concrete write operand or its link walk incomplete.
					truncated = truncated || links.opaque
				}
				break
			}
		}
	}
	// A move onto an existing link to a file replaces the link: those
	// entries are described as the entry itself (GAP-2558).
	var replacedLinks map[string]bool
	if links.known && !links.opaque && len(links.aliases) == 0 {
		destinations := PlainMoveDestinations(facts)
		for path := range statementMoves {
			destinations[path] = true
		}
		noTarget := noTargetMoveDestinations(facts)
		for path := range statementNoTarget {
			if noTarget == nil {
				noTarget = map[string]bool{}
			}
			noTarget[path] = true
		}
		replacedLinks = movedOntoLinkEntriesOf(destinations, noTarget)
	}
	// A native patch call names its files in the call, not in a shell command.
	nativePatch := isApplyPatchToolName(tool) || hermesV4A
	// A delete of a typed file tool or a patch removes the final name, so
	// the target map describes it as that entry (its directory followed, the
	// final name kept), never as the file a link there reaches.
	// An apply_patch command in a shell call removes the same names, so its
	// Delete File entries are listed alike; the other deletes of a shell
	// command (rm, unlink) keep their own reading.
	deletedEntries := deletedFileEntries(facts, !nativePatch && !actionfacts.PathTool(tool))
	targets := map[string]string{CWDKey: cwd}
	// The fixed part counts the truncation marker, so setting it never
	// exceeds the budget.
	size := 2 + len(jsonString(CWDKey)) + 1 + len(jsonString(cwd)) + 1 + len(jsonString(TruncatedKey)) + 1 + 3 +
		len(jsonString(BudgetKey)) + 1 + 3 + 1
	// The folder the call runs in, as the model gave it, is reserved here: a
	// long operand list fills the map up to the budget, and this fact must
	// not be what the budget is short of at the end (GAP-0991).
	if callWorkdir != "" {
		size += len(jsonString(CallWorkdirKey)) + 1 + len(jsonString(callWorkdir)) + 1
	}
	// overBudget is set when an operand or fact is left out only because the
	// map is full (BudgetKey).
	overBudget := false
	// omittedPlain holds the plain operands left out for the byte budget
	// (OmittedPlainKey); omittedPlainBytes is their size in the fact.
	var omittedPlain []string
	omittedPlainSeen := map[string]bool{}
	omittedPlainBytes := 0
	var cwdPhysical string
	cwdPhysicalRead := false
	if protectedDecision {
		// The protected-target reading goes in first, so no operand list,
		// however long, can push it out of the bounded map (GAP-0151): an
		// operand the map omits must never read as no protected target.
		targets[ActionDecisionKey] = ProtectedTargetDecision
		size += len(jsonString(ActionDecisionKey)) + 1 + len(jsonString(ProtectedTargetDecision)) + 1
	}
	if noDereferenceTouchSafe {
		targets[NoDereferenceTouchSafeKey] = "1"
		size += len(jsonString(NoDereferenceTouchSafeKey)) + 1 + len(jsonString("1")) + 1
	}
	if backupUnresolved {
		targets[BackupUnresolvedKey] = "1"
		size += len(jsonString(BackupUnresolvedKey)) + 1 + len(jsonString("1")) + 1
	}
	// A write operand with a .. component the client cannot walk is an
	// unknown target, for a managed gateway as for a per-user one
	// (rel-1-0-10:GAP-1007).
	if DotDotWalkUnresolved(facts, cwd) {
		targets[DotDotWalkUnresolvedKey] = "1"
		size += len(jsonString(DotDotWalkUnresolvedKey)) + 1 + len(jsonString("1")) + 1
	}
	// A shell operand is already the literal path the shell opens; only a
	// path fact can still carry unexpanded syntax.
	var dotDotOperands []string
	add := func(path string, literal, safeRedirect bool) {
		if path == "" || !literal && (strings.ContainsAny(path, "*?[]$`") || strings.HasPrefix(path, "~")) {
			return
		}
		written := path
		path = OperandPath(path, cwd)
		if old, present := targets[path]; present {
			if safeRedirect {
				return
			}
			size -= len(jsonString(path)) + 1 + len(jsonString(old)) + 1
			delete(targets, path)
		}
		if len(path) > MaxWriteTargetPathBytes {
			truncated = true
			return
		}
		if len(targets)-1 >= MaxWriteTargets {
			truncated, overBudget = true, true
			return
		}
		resolved, ok := "", false
		resolutionPath := path
		aliasKnown := true
		if strings.HasPrefix(path, "/proc/self/cwd/") {
			resolutionPath, aliasKnown = ResolveProcSelfCWDTarget(path, cwd)
		}
		if aliasKnown && links.known {
			resolved, ok = links.resolve(resolutionPath, protected)
		} else if aliasKnown && !links.opaque {
			// The command may name an unknown program, but it has no
			// proved link operation. Resolve this operand in the caller's
			// filesystem instead of carrying a false unknown-target fact.
			if direct, directOK := resolveWritePath(resolutionPath, 0); directOK {
				resolved, ok = protected.target(direct)
			}
		} else if aliasKnown && safeRedirect {
			if direct, directOK := resolveWritePath(resolutionPath, 0); directOK {
				resolved, ok = protected.target(direct)
			}
		} else if aliasKnown && links.opaque && (!links.opaqueTarget(resolutionPath) || !links.opaqueTargetExceptCopy(resolutionPath, resolutionPath) && links.placedCopyDestination(resolutionPath)) {
			resolved, ok = links.resolve(resolutionPath, protected)
		}
		// A plain archive can leave no client-side opaque scope even when
		// the managed gateway cannot read it. Preserve the copy's own-write
		// fact independently so that gateway can exempt only this destination.
		if aliasKnown && (links.opaque || links.copyDestinationCount(resolutionPath) == 1) {
			if fact := links.opaqueScopeFact(resolutionPath); fact != "" {
				opaqueFacts[OpaqueScopeFactPrefix+resolutionPath] = fact
			}
		}
		entryOnly := false
		if replacedLinks[path] || deletedEntries[path] {
			// mv replaces the link entry and a delete removes it: only its
			// directory is followed, the file the link names is not written
			// (GAP-2558).
			if parent, parentOK := ResolveWriteTarget(filepath.Dir(path)); parentOK {
				resolved, ok, entryOnly = filepath.Join(parent, filepath.Base(path)), true, true
			}
		}
		if ok && aliasKnown && !entryOnly && !protected.has(resolved) {
			// Only the directory is followed: a link that is the final name
			// may be replaced, not followed (sed -i on the link).
			if state, inState := links.stateTarget(filepath.Dir(resolutionPath), home, protected); inState {
				resolved = filepath.Join(state, filepath.Base(resolutionPath))
			}
		}
		if ok && nativePatch && !entryOnly {
			// A hard link keeps its own name while it is a state file: a
			// managed gateway cannot compare the identity of a file in the
			// user's project, so the target map names the state file the
			// patch target is (the full active-state set, read fresh; GAP-0488,
			// GAP-0073). An ordinary single-link target costs one stat. Where
			// the state cannot be proved the target is left unresolved, so
			// the patch is not attested.
			state, same, complete := ResolveActiveStateIdentity(resolved, home)
			switch {
			case !complete:
				ok = false
			case same:
				resolved = state
			}
		}
		if runtime.GOOS == "windows" && !ok && aliasKnown && links.known && !links.opaque && !entryOnly &&
			!nativePatch && !actionfacts.PathTool(tool) &&
			strings.Contains(filepath.ToSlash(resolutionPath), "/../") {
			// A dangling directory link before .. can later lead to a
			// protected target. Carry the physical destination as a possible
			// write target while the exact raw spelling remains the map key.
			if physical, _, found := ResolveWriteTargetPastDanglingStepUp(resolutionPath); found {
				resolved, ok = protected.target(physical)
			}
		}
		linkText := ""
		if !ok && aliasKnown && !entryOnly {
			if text, reached := linkTextWritePath(resolutionPath); reached && text != filepath.Clean(path) {
				linkText = text
			} else if nativePatch || actionfacts.PathTool(tool) {
				// A file tool or an apply_patch header creates the directories
				// on the way of its file, so a step up out of one that does not
				// exist is the cleaned name. The answer stays empty (the spelling
				// cannot be opened, and the patch watch reads it as unchanged
				// only while it still cannot), and the file it leads to is its
				// text, which a managed gateway judges as it judges the text of
				// a directory closed to the user.
				if past, found, changed := ResolveWriteTargetPastMissingStepUps(resolutionPath); changed && found {
					linkText, _ = protected.target(past)
				}
			}
		}
		if !ok {
			resolved = ""
		}
		entry := len(jsonString(path)) + 1 + len(jsonString(resolved)) + 1
		// The link text is what tells a managed gateway that an empty answer
		// means a directory closed to the user and not a command without
		// proof, so the answer and its link text are one entry: when both
		// do not fit, the operand is left out and the map says it is
		// incomplete, never an empty answer without its text.
		linkKey, linkCost := LinkTextFactPrefix+path, 0
		if linkText != "" {
			linkCost = len(jsonString(linkKey)) + 1 + len(jsonString(linkText)) + 1
		}
		if size+entry+linkCost > maxEncodedTargets-omittedPlainReserve && ok && linkText == "" && !entryOnly &&
			!nativePatch && aliasKnown && !links.opaque && links.copyDestinationCount(resolutionPath) == 0 &&
			!protected.has(resolved) && len(instructions.Identities(resolved)) == 0 {
			if !cwdPhysicalRead {
				cwdPhysical, _ = ResolveWriteTarget(cwd)
				cwdPhysicalRead = true
			}
			name, plain := path, resolved == path
			if rest, below := strings.CutPrefix(path, cwd+string(filepath.Separator)); below && filepath.IsAbs(cwd) {
				name = rest
				plain = plain || cwdPhysical != "" && resolved == filepath.Join(cwdPhysical, rest)
			}
			if plain && !strings.ContainsAny(name, "\n\x00") &&
				(omittedPlainSeen[name] || omittedPlainBytes+len(name)+2 <= omittedPlainReserve/2) {
				if !omittedPlainSeen[name] {
					omittedPlainSeen[name] = true
					omittedPlain = append(omittedPlain, name)
					omittedPlainBytes += len(name) + 2
				}
				truncated, overBudget = true, true
				return
			}
		}
		if size+entry+linkCost > maxEncodedTargets {
			truncated, overBudget = true, true
			return
		}
		size += entry + linkCost
		targets[path] = resolved
		if linkText != "" {
			targets[linkKey] = linkText
		}
		if entryOnly {
			key := ReplacedLinkFactPrefix + path
			if cost := len(jsonString(key)) + 1 + len(jsonString("1")) + 1; size+cost <= maxEncodedTargets {
				targets[key] = "1"
				size += cost
			}
		}
		// OperandPath applies a dot-dot step only where this process reads
		// the folder in front of it as a plain directory
		// (rel-1-0-10:GAP-1648). A managed gateway that cannot read the
		// user's home keeps the same operand raw and asks by that spelling,
		// so the answer is listed under the uncleaned spelling as well: the
		// step was applied because the kernel climbs to the same folder, so
		// both name the same file. Listed by the clean spelling alone, a
		// managed gateway found no answer for a write through
		// ordinary/../link or ../project/link and allowed what the
		// per-user gateway blocks (rel-1-0-10:GAP-2294).
		if raw := operandRawSpelling(written, cwd); raw != path && hasDotDotStep(filepath.ToSlash(raw)) && len(raw) <= MaxWriteTargetPathBytes {
			// The raw spelling follows the clean key's rule: a later writer
			// of the same spelling replaces the answer of an earlier one
			// (safeRedirect keeps it), or a gateway that keeps the step raw
			// read the earlier, weaker answer (CHK-RF-VB7D N1).
			if old, present := targets[raw]; present && !safeRedirect {
				size -= len(jsonString(raw)) + 1 + len(jsonString(old)) + 1
				delete(targets, raw)
			}
			if _, present := targets[raw]; !present {
				cost := len(jsonString(raw)) + 1 + len(jsonString(resolved)) + 1
				if linkText != "" {
					cost += len(jsonString(LinkTextFactPrefix+raw)) + 1 + len(jsonString(linkText)) + 1
				}
				if entryOnly {
					cost += len(jsonString(ReplacedLinkFactPrefix+raw)) + 1 + len(jsonString("1")) + 1
				}
				if len(targets)-1 >= MaxWriteTargets || size+cost > maxEncodedTargets {
					truncated, overBudget = true, true
				} else {
					size += cost
					targets[raw] = resolved
					if linkText != "" {
						targets[LinkTextFactPrefix+raw] = linkText
					}
					if entryOnly {
						targets[ReplacedLinkFactPrefix+raw] = "1"
					}
				}
			}
		}
		if resolved != "" && !entryOnly {
			// Protection follows the file: a symlink, a hard link, a case or
			// short-name variant of an instruction file, and the physical
			// file a symlinked one reaches (GAP-0869, GAP-0971).
			noteIdentity(resolved)
		}
	}
	// A bounded assignment at the end of a long AND-list is listed first so
	// ordinary preceding redirects cannot exhaust the client's target map.
	for _, operand := range assignedOperands {
		add(operand, true, false)
	}
	// Exact shell operands take precedence over a duplicate PathFact. Their
	// early-redirect exemption must not cover a later command writer.
	for i, operand := range operands {
		add(operand, true, i < len(safeRedirects) && safeRedirects[i].Safe)
	}
	for _, operand := range literalOperands {
		add(operand, true, false)
	}
	// A write that reaches the DefenseClaw state tree only through a known
	// value or the directory of an in-place editor entry is listed with the
	// state name (stateOperand). The gateway blocks a state name whatever
	// file identity it has, so no identity evidence is read for it.
	for _, operand := range stateOperands {
		key, state, inState := operand.path, "", false
		if operand.entry {
			key = InPlaceEntryFactPrefix + operand.path
			state, inState = links.stateEntry(operand.path, home, protected)
		} else {
			state, inState = links.stateReach(operand.path, home, protected)
		}
		if !inState || targets[key] == state {
			continue
		}
		if old, present := targets[key]; present {
			size -= len(jsonString(key)) + 1 + len(jsonString(old)) + 1
			delete(targets, key)
		}
		if len(operand.path) > MaxWriteTargetPathBytes {
			truncated = true
			continue
		}
		cost := len(jsonString(key)) + 1 + len(jsonString(state)) + 1
		if len(targets)-1 >= MaxWriteTargets || size+cost > maxEncodedTargets {
			truncated, overBudget = true, true
			continue
		}
		size += cost
		targets[key] = state
	}
	// The link walk places copy destinations after a leading cd. In
	// particular, a destination named by an assignment after `cd DIR &&`
	// is absent from the starting-directory operand lists; the client
	// must still resolve it for a managed gateway (GAP-0362).
	if links.cds {
		for _, destination := range links.placedCopyDestinations {
			add(destination, true, false)
		}
	}
	for _, operand := range directoryOperands {
		add(operand.Path, true, operand.Safe)
	}
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessWrite && candidate.Access != actionfacts.PathAccessAppend {
			continue
		}
		path, rawStepUp := candidate.Resolved, ""
		if path == "" {
			path = candidate.Normalized
		}
		if raw, ok := RawDotDotOperandForFact(candidate, cwd); ok {
			path = raw
		} else if pathFactIsNativeWrite(tool, candidate, facts.Commands) &&
			!strings.ContainsAny(candidate.Value, "*?[]$\x60~") {
			// A write of a file tool or an apply_patch header that steps up
			// a directory is listed by the raw spelling as well as by the
			// clean one: the links before the step (the working directory of
			// the call is one) are walked as the operating system walks
			// them, and the gateway finds the answer by the same key.
			if raw, steps := actionfacts.StepUpSpelling(candidate.Value, cwd); steps {
				rawStepUp = raw
			}
		}
		if value := filepath.ToSlash(candidate.Value); value == ".." || strings.HasPrefix(value, "../") {
			dotDotOperands = append(dotDotOperands, candidate.Value)
		}
		if slices.Contains(operands, path) && pathFactIsRedirect(candidate, facts.Commands) {
			continue
		}
		add(path, false, false)
		if rawStepUp != "" {
			add(rawStepUp, false, false)
		}
	}
	// A typed file tool that reads a file reaches the file a link names, as
	// a write does, and a managed gateway behind ProtectHome cannot follow a
	// link in the project of the user: the file a read through a link
	// reaches is listed, so the read gets the verdict of that file by name.
	// A path that is no link names itself and needs no entry.
	if actionfacts.PathTool(tool) {
		for _, candidate := range facts.Paths {
			if candidate.Access != actionfacts.PathAccessRead || !filepath.IsAbs(candidate.Resolved) ||
				strings.ContainsAny(candidate.Resolved, "*?[]$`") {
				continue
			}
			path := filepath.Clean(candidate.Resolved)
			if _, listed := targets[path]; listed || len(path) > MaxWriteTargetPathBytes || len(targets)-1 >= MaxWriteTargets {
				continue
			}
			physical, ok := ResolveWriteTarget(path)
			if !ok || physical == path {
				continue
			}
			cost := len(jsonString(path)) + 1 + len(jsonString(physical)) + 1
			if size+cost > maxEncodedTargets {
				truncated, overBudget = true, true
				continue
			}
			size += cost
			targets[path] = physical
		}
	}
	// A delete removes the final name, so only its directory is followed.
	// Behind ProtectHome, PrivateTmp and PrivateDevices a managed gateway
	// cannot follow that directory through a disk link or a link the command
	// makes, so a delete whose entry lands in the DefenseClaw state tree is
	// listed with that entry (GAP-2549). Removing a link itself names the
	// link, not what it reaches, and is not listed.
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessDelete || strings.HasSuffix(candidate.Value, "/") {
			continue
		}
		path := candidate.Resolved
		if path == "" {
			path = candidate.Normalized
		}
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "*?[]$`") {
			continue
		}
		path = filepath.Clean(path)
		if _, listed := targets[path]; listed || len(path) > MaxWriteTargetPathBytes || len(targets)-1 >= MaxWriteTargets {
			continue
		}
		entry, inState := links.stateEntry(path, home, protected)
		if !inState {
			continue
		}
		cost := len(jsonString(path)) + 1 + len(jsonString(entry)) + 1
		if size+cost > maxEncodedTargets {
			truncated, overBudget = true, true
			continue
		}
		size += cost
		targets[path] = entry
	}
	// An apply_patch edit names its files in the patch envelope, not in a
	// redirect. Unknown targets make the map incomplete.
	patchTargets, patchKnown := ApplyPatchClientTargets(tool, args, "", cwd, home)
	if hermesV4A {
		// The V4A headers, read as Hermes reads them, are the whole target
		// list; the apply_patch envelope reading does not apply.
		patchTargets, patchKnown = hermesV4ATargets, hermesV4AKnown
	}
	truncated = truncated || !patchKnown
	patchListed := patchKnown && len(patchTargets) > 0
	for _, target := range patchTargets {
		add(target, true, false)
		if targets[OperandPath(target, cwd)] == "" {
			patchListed = false
		}
	}
	// The kernel resolves ".." against the physical directory, so from a
	// linked cwd a relative "../x" write lands beside the link's target, not
	// in the lexical parent (cd .. stays lexical). Describe that target too,
	// with its identities, for a gateway that cannot stat the home
	// (GAP-1501, instr-protect request).
	if physicalCWD := sourceFacts[DirectoryFactPrefix+cwd]; filepath.IsAbs(physicalCWD) && physicalCWD != cwd {
		for _, operand := range dotDotOperands {
			if physical := filepath.Join(physicalCWD, operand); physical != OperandPath(operand, cwd) {
				add(physical, true, false)
			}
		}
	}
	if (isApplyPatchToolName(tool) || hermesV4A) && patchListed {
		entry := len(jsonString(PatchCompleteKey)) + 1 + len(jsonString("1")) + 1
		if size+entry > maxEncodedTargets || len(targets) >= MaxWriteTargets+2 {
			return incompleteEvidenceKeeping(cwd, protectedDecision)
		}
		targets[PatchCompleteKey] = "1"
		size += entry
	}
	// Each static reading of a call with a runtime-expanded operand word
	// (GAP-2477) is one way the call runs: its write targets are resolved
	// through the link walk of that reading, whose argv is complete, and
	// listed when the call as written did not list them already.
	for _, reading := range dynamicReadings {
		readingInput := input
		readingInput.Tool, readingInput.Args, readingInput.Command = "Bash", nil, reading
		readingFacts := actionfacts.Analyze(readingInput).AtHookFolder()
		truncated = truncated || readingFacts.Parse.Status == actionfacts.StatusLimitExceeded
		readingPaths, _, _ := ShellWriteOperands(reading, cwd, home)
		readingPaths = append(readingPaths, LiteralWriteOperands(reading, cwd, home)...)
		readingDirectories, readingUnknown := ShellDirectoryWriteOperands(reading, cwd, home, sourceFacts, true, false)
		truncated = truncated || readingUnknown
		for _, operand := range readingDirectories {
			readingPaths = append(readingPaths, operand.Path)
		}
		for _, candidate := range readingFacts.Paths {
			if candidate.Access == actionfacts.PathAccessWrite || candidate.Access == actionfacts.PathAccessAppend {
				if candidate.Resolved != "" {
					readingPaths = append(readingPaths, candidate.Resolved)
				}
			}
		}
		callLinks := links
		links = commandLinksWithFacts(reading, cwd, home, sourceFacts, true)
		for _, path := range readingPaths {
			key := OperandPath(path, cwd)
			old, listed := targets[key]
			if listed && old != "" {
				// A reading that reads a copy of links on disk as those links
				// may find a protected file the call as written, read with
				// the opaque copy scope, did not: that answer is the
				// reading's, so the gateway judges the reading by it
				// (rel-1-0-6:GAP-0274).
				if links.known && len(links.aliases) > 0 {
					if resolved, ok := links.resolve(key, protected); ok && resolved != old && protected.has(resolved) {
						readingTargets[ReadingTargetPrefix+key] = resolved
					}
				}
				continue
			}
			add(path, true, false)
			if !listed {
				continue
			}
			// The call as written keeps its unknown answer; the answer of
			// this reading is a fact of the reading only.
			resolved, present := targets[key]
			if present {
				size -= len(jsonString(key)) + 1 + len(jsonString(resolved)) + 1
			}
			targets[key] = ""
			size += len(jsonString(key)) + 1 + len(jsonString("")) + 1
			if previous, seen := readingTargets[ReadingTargetPrefix+key]; seen && previous != resolved {
				resolved = ""
			}
			readingTargets[ReadingTargetPrefix+key] = resolved
		}
		links = callLinks
	}
	for key, value := range sourceFacts {
		entry := len(jsonString(key)) + 1 + len(jsonString(value)) + 1
		if len(targets)-1 >= MaxWriteTargets || size+entry > maxEncodedTargets {
			truncated, overBudget = true, true
			break
		}
		targets[key] = value
		size += entry
	}
	// A fact that does not fit is omitted; the gateway reads a missing fact
	// as unknown, so the map need not be marked truncated for it.
	for _, extra := range []map[string]string{opaqueFacts, globFacts, walkFacts, readingTargets} {
		for _, key := range slices.Sorted(maps.Keys(extra)) {
			entry := len(jsonString(key)) + 1 + len(jsonString(extra[key])) + 1
			if len(targets)-1 >= MaxWriteTargets || size+entry > maxEncodedTargets {
				break
			}
			targets[key] = extra[key]
			size += entry
		}
	}
	if links.movesStable && links.known && !links.opaque {
		entry := len(jsonString(LinksStableKey)) + 1 + len(jsonString("1")) + 1
		if size+entry <= maxEncodedTargets && len(targets) < MaxWriteTargets+2 {
			targets[LinksStableKey] = "1"
			size += entry
		}
	}
	if callWorkdir != "" {
		// The folder the call runs in, as the model gave it: a gateway that
		// cannot read the rollout judges the call there (GAP-0991).
		if size > maxEncodedTargets || len(targets) >= MaxWriteTargets+2 {
			return incompleteEvidenceKeeping(cwd, protectedDecision)
		}
		targets[CallWorkdirKey] = callWorkdir
	}
	identity := strings.Join(identities, "\x00")
	// A script body this call could not read (the call wait for a network
	// share, or the links on its path past the bound) is told to the gateway:
	// only this reader opens the user home (ShareBodyUnreadKey).
	if unread := shareBodyUnreadFact(); unread != "" {
		entry := len(jsonString(ShareBodyUnreadKey)) + 1 + len(jsonString(unread)) + 1
		if size+entry > maxEncodedTargets || len(targets) >= MaxWriteTargets+2 {
			return unprovenEvidence(cwd, unprovenReason, identity, protectedDecision, backupUnresolved)
		}
		targets[ShareBodyUnreadKey] = unread
		size += entry
	}
	if unprovenReason != "" {
		entry := len(jsonString(UnprovenReasonKey)) + 1 + len(jsonString(unprovenReason)) + 1
		if size+entry > maxEncodedTargets || len(targets) >= MaxWriteTargets+2 {
			return unprovenEvidence(cwd, unprovenReason, identity, protectedDecision, backupUnresolved)
		}
		targets[UnprovenReasonKey] = unprovenReason
		size += entry
	}
	if identity != "" {
		entry := len(jsonString(InstructionIdentityKey)) + 1 + len(jsonString(identity)) + 1
		if size+entry > maxEncodedTargets || len(targets) >= MaxWriteTargets+3 {
			return unprovenEvidence(cwd, unprovenReason, identity, protectedDecision, backupUnresolved)
		}
		targets[InstructionIdentityKey] = identity
		size += entry
	}
	if awkFiles != "" {
		entry := len(jsonString(AwkFilesKey)) + 1 + len(jsonString(awkFiles)) + 1
		if size+entry > maxEncodedTargets || len(targets) >= MaxWriteTargets+4 {
			// A gateway that cannot read the files cannot place them.
			truncated = true
		} else {
			targets[AwkFilesKey] = awkFiles
			size += entry
		}
	}
	if len(fileIdentities) > 0 {
		value := strings.Join(fileIdentities, ",")
		entry := len(jsonString(FileIdentitiesKey)) + 1 + len(jsonString(value)) + 1
		if size+entry > maxEncodedTargets || len(targets) >= MaxWriteTargets+4 {
			// A gateway that cannot read the files cannot place them.
			truncated = true
		} else {
			targets[FileIdentitiesKey] = value
			size += entry
		}
	}
	for _, file := range slices.Sorted(maps.Keys(writeIdentities)) {
		key := WriteIdentityPrefix + file
		entry := len(jsonString(key)) + 1 + len(jsonString(writeIdentities[file])) + 1
		if size+entry > maxEncodedTargets || len(targets) >= 2*MaxWriteTargets+5 {
			truncated = true
			break
		}
		targets[key] = writeIdentities[file]
		size += entry
	}
	// The first sighting of every directory the call works in or writes to
	// (ReachedInstructionsKey), with the parents and home folders while they
	// fit, else without them (a deep working directory). One that does not
	// fit is omitted: the gateway keeps the call-time proof for those
	// directories.
	reached := []string{cwd}
	for _, target := range slices.Sorted(maps.Keys(targets)) {
		if strings.HasPrefix(target, "\x00") || !filepath.IsAbs(target) {
			continue
		}
		reached = append(reached, filepath.Dir(target))
		if resolved := targets[target]; filepath.IsAbs(resolved) {
			reached = append(reached, filepath.Dir(resolved))
		}
	}
	// A directory the call moves or removes is sighted before it goes, so
	// a directory the session created keeps its identity under the name a
	// mv gives it, also when no call reached it before (GAP-1432).
	for _, candidate := range facts.Paths {
		path := movedDirectorySightingPath(candidate, facts, cwd)
		if path == "" {
			continue
		}
		if info, err := pathLstat(path); err == nil && info.IsDir() &&
			info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
			reached = append(reached, path)
		}
	}
	for _, directories := range [][]string{append(slices.Clone(reached), InstructionDirectories(cwd, home)...), reached} {
		value := reads.reachedEvidence(directories)
		if value == "" {
			continue
		}
		entry := len(jsonString(ReachedInstructionsKey)) + 1 + len(jsonString(value)) + 1
		if size+entry <= maxEncodedTargets && len(targets) < 2*MaxWriteTargets+5 {
			targets[ReachedInstructionsKey] = value
			size += entry
			break
		}
	}
	if truncated {
		targets[TruncatedKey] = "1"
		if overBudget {
			targets[BudgetKey] = "1"
			if len(omittedPlain) > 0 {
				value := strings.Join(omittedPlain, "\n")
				entry := len(jsonString(OmittedPlainKey)) + 1 + len(jsonString(value)) + 1
				if size+entry <= maxEncodedTargets && len(targets) < 2*MaxWriteTargets+5 {
					targets[OmittedPlainKey] = value
				}
			}
		}
	}
	encoded, err := json.Marshal(targets)
	if err != nil || len(encoded) > maxEncodedTargets {
		return incompleteEvidenceKeeping(cwd, protectedDecision)
	}
	if watch != nil {
		*watch = patchTargetWatchOf(targets, home)
	}
	return base64.RawURLEncoding.EncodeToString(encoded)
}

// overLimitBoundedTwinFacts are the facts of the bounded twin of a limit-
// exceeded shell call (actionfacts.OverLimitCommandBoundedTwin): the same call
// within the limits, which the gateway judges in its place.
func overLimitBoundedTwinFacts(input actionfacts.Input, facts actionfacts.Facts) (actionfacts.Facts, bool) {
	twin, ok := actionfacts.OverLimitCommandBoundedTwin(input, facts)
	if !ok {
		return actionfacts.Facts{}, false
	}
	return actionfacts.Analyze(twin).AtHookFolder(), true
}

// movedDirectorySightingPath names a directory a complete, plain move may
// take before the call runs. ActionFacts leaves a POSIX relative operand
// unresolved under a Windows cwd outside the trusted home. For this local
// sighting only, the native cwd still names the source of a single mv call.
func movedDirectorySightingPath(candidate actionfacts.PathFact, facts actionfacts.Facts, cwd string) string {
	if candidate.Access != actionfacts.PathAccessDelete {
		return ""
	}
	if filepath.IsAbs(candidate.Resolved) {
		return filepath.Clean(candidate.Resolved)
	}
	if runtime.GOOS != "windows" || facts.Parse.Dialect != actionfacts.DialectPOSIX ||
		!filepath.IsAbs(cwd) || candidate.Resolved != "" || candidate.Flavor != actionfacts.PathFlavorPOSIX ||
		len(facts.Commands) != 1 {
		return ""
	}
	command := facts.Commands[0]
	if command.ID != candidate.CommandID || !command.ArgvComplete ||
		!slices.Contains(command.Operations, actionfacts.OperationMove) {
		return ""
	}
	value := candidate.Value
	if value == "" || strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~") ||
		strings.HasPrefix(value, "-") || strings.ContainsAny(value, "\\:*?[]$`{}") {
		return ""
	}
	return filepath.Join(cwd, filepath.FromSlash(value))
}

// copilotCall returns the tool name and the projected arguments of a Copilot
// hook body as the gateway's profile for its dialect reads them
// (copilotargs.LocalDialect and CLIHookLocalEvent), and whether another spelling
// of the tool name or arguments carries a different value. A Local body with
// CLI-only fields is also incomplete. A native PermissionRequest
// reads toolInput only when toolArgs is absent, through the projection the
// gateway's profile uses (copilotargs.PermissionToolArgs): an edit whose
// diff does not prove the declared target is incomplete. The other
// dialect's fields and generic aliases are spellings the gateway ignores.
func copilotCall(envelope map[string]json.RawMessage, surface, event string) (json.RawMessage, json.RawMessage, bool, bool) {
	var hookEvent string
	_ = json.Unmarshal(envelope["hook_event_name"], &hookEvent)
	_, local := copilotargs.LocalDialect(surface, event)
	_, localFromCLI := copilotargs.CLIHookLocalEvent(event, hookEvent)
	localFromCLI = surface == "" && localFromCLI
	local = local || localFromCLI
	toolNames := []string{"toolName", "tool_name"}
	argNames := []string{"toolArgs", "tool_input", "toolInput", "tool_args", "args", "arguments"}
	var nativeHook string
	_ = json.Unmarshal(envelope["hookName"], &nativeHook)
	_, hasToolArgs := envelope["toolArgs"]
	nativePermission := !local && event == "permissionRequest" && nativeHook == "permissionRequest" &&
		!hasToolArgs && aliasSet(envelope["toolInput"])
	if local {
		toolNames[0], toolNames[1] = toolNames[1], toolNames[0]
		argNames[0], argNames[1] = argNames[1], argNames[0]
	} else if nativePermission {
		argNames[0], argNames[2] = argNames[2], argNames[0]
	}
	toolRaw, toolConflict := dialectAlias(envelope, toolNames)
	rawArgs, argsConflict := dialectAlias(envelope, argNames)
	if !local && (hookEvent != "" || aliasSet(envelope["tool_name"]) || aliasSet(envelope["tool_input"])) {
		toolConflict = true
	}
	if local && (aliasSet(envelope["toolName"]) || aliasSet(envelope["toolArgs"])) {
		toolConflict = true
	}
	if localFromCLI {
		for key := range envelope {
			if copilotargs.CLIHookLocalForeignField(key) {
				toolConflict = true
				break
			}
		}
	}
	var tool string
	_ = json.Unmarshal(toolRaw, &tool)
	tool = strings.TrimSpace(tool)
	// Both profiles project an arguments field that is present, null
	// included, and read none when it is absent.
	if _, present := envelope[argNames[0]]; !present {
		return toolRaw, nil, toolConflict, argsConflict
	}
	var value any
	if json.Unmarshal(rawArgs, &value) != nil {
		value = nil
	}
	if local {
		name, args := copilotargs.LocalCall(tool, value)
		if name != tool {
			toolRaw, _ = json.Marshal(name)
		}
		return toolRaw, args, toolConflict, argsConflict
	}
	if nativePermission {
		projected := copilotargs.PermissionToolArgs(tool, value)
		return toolRaw, projected, toolConflict, argsConflict || (tool == "edit" && len(projected) == 0)
	}
	return toolRaw, copilotargs.CLIToolArgs(tool, value), toolConflict, argsConflict
}

// dialectAlias returns the value of names[0], the one spelling a Copilot
// profile reads, and whether another of names carries a value other than
// null that differs from it (or is set while names[0] is not).
func dialectAlias(envelope map[string]json.RawMessage, names []string) (json.RawMessage, bool) {
	value := bytes.TrimSpace(envelope[names[0]])
	conflict := false
	for _, name := range names[1:] {
		other := envelope[name]
		if aliasSet(other) {
			conflict = conflict || !aliasSet(value) || !sameAliasValue(value, bytes.TrimSpace(other))
		}
	}
	return value, conflict
}

// aliasSet reports a field present with a value other than null.
func aliasSet(value json.RawMessage) bool {
	value = bytes.TrimSpace(value)
	return len(value) != 0 && !bytes.Equal(value, []byte("null"))
}

// firstAlias returns the first of names that envelope carries with a value
// other than null, its name, and whether another of names carries a different
// value: a string, compared with surrounding space trimmed as the gateway
// reads a tool name, or any other JSON value, compared compacted.
// cursorShellCall is the call of a Cursor beforeShellExecution event as the
// gateway judges it (connector.CursorTrustedShellArgs): the shell tool with
// the event's command. The event names no tool and has no tool_input, so its
// call was described by no map: a gateway behind ProtectHome then had no
// placement for a write only the map shows, and a .NET write or a redirect
// of the DefenseClaw config through Cursor allowed in the managed tiers while
// the same write blocked on every other shell route.
func cursorShellCall(connector, event string, envelope map[string]json.RawMessage) (json.RawMessage, json.RawMessage, bool) {
	if !strings.EqualFold(strings.TrimSpace(connector), "cursor") || !strings.EqualFold(event, "beforeShellExecution") {
		return nil, nil, false
	}
	var command string
	if json.Unmarshal(envelope["command"], &command) != nil || strings.TrimSpace(command) == "" {
		return nil, nil, false
	}
	// The gateway's spelling of the call (encodeTrustedShellArgs): no HTML
	// escapes, so a > or & in the command is the same text on both sides.
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(map[string]string{"command": command}) != nil {
		return nil, nil, false
	}
	return json.RawMessage(`"shell"`), bytes.TrimSuffix(out.Bytes(), []byte("\n")), true
}

func firstAlias(envelope map[string]json.RawMessage, names []string) (json.RawMessage, string, bool) {
	var first json.RawMessage
	var firstName string
	conflict := false
	for _, name := range names {
		value := bytes.TrimSpace(envelope[name])
		if !aliasSet(value) {
			continue
		}
		if first == nil {
			first, firstName = value, name
			continue
		}
		conflict = conflict || !sameAliasValue(first, value)
	}
	return first, firstName, conflict
}

func sameAliasValue(a, b json.RawMessage) bool {
	var textA, textB string
	if json.Unmarshal(a, &textA) == nil && json.Unmarshal(b, &textB) == nil {
		return strings.TrimSpace(textA) == strings.TrimSpace(textB)
	}
	var compactA, compactB bytes.Buffer
	if json.Compact(&compactA, a) != nil || json.Compact(&compactB, b) != nil {
		return false
	}
	return bytes.Equal(compactA.Bytes(), compactB.Bytes())
}

// PatchTargetWatch reads the targets of a patch the hook attested complete
// (PatchCompleteKey in the evidence the hook sent the gateway) again. Behind
// ProtectHome the gateway cannot read a patch target a second time, so the
// hook is the only party that can, after the gateway has answered and again
// once the answer is written. It is nil for evidence that does not attest a
// complete patch, and a nil watch never reports a change.
type PatchTargetWatch struct {
	targets map[string]string
	// entries are the targets the evidence attests as an entry (a delete
	// removes the final name, so only its directory is followed): they are
	// read again as an entry, never as the file a link there reaches.
	entries map[string]bool
	home    string
	// protected is read at the first Changed, which is after the gateway
	// answered, so it is never older than that answer.
	protectedOnce sync.Once
	protected     protectedFiles
}

// patchTargetWatchOf returns the watch of the final evidence map targets, or
// nil when it does not attest a complete patch. Only the targets it lists as
// absolute paths are kept.
func patchTargetWatchOf(targets map[string]string, home string) *PatchTargetWatch {
	if targets[PatchCompleteKey] != "1" {
		return nil
	}
	watch := &PatchTargetWatch{targets: make(map[string]string, len(targets)), home: home}
	for path, attested := range targets {
		if filepath.IsAbs(path) {
			watch.targets[path] = attested
			if targets[ReplacedLinkFactPrefix+path] == "1" {
				if watch.entries == nil {
					watch.entries = map[string]bool{}
				}
				watch.entries[path] = true
			}
		}
	}
	return watch
}

// Changed reports that a listed target no longer reads as attested: it
// resolves to another file than it did, to a protected key file, or, by file
// identity, to a file of the active DefenseClaw state (a link, a hard link or
// a swap made since). Only where a target leads is compared, never the
// identity of the file at the path against the first reading: an editor that
// saves the same ordinary path again has not changed the patch.
func (w *PatchTargetWatch) Changed() bool {
	if w == nil {
		return false
	}
	w.protectedOnce.Do(func() { w.protected = newProtectedFiles(w.home) })
	links := shellLinks{known: true}
	for path, attested := range w.targets {
		if attested == "" && stepsUpFromMissingDirectory(path) {
			// A spelling the hook could not place when it read the patch (a
			// step up from a directory that does not exist, listed beside
			// the clean spelling the gateway judged) and that still steps
			// up from a missing directory leads nowhere: the operating
			// system cannot open it either. It reads as changed once a
			// link or a directory stands there, and any other spelling the
			// walk cannot place (a protected file it cannot identify, a
			// link it cannot read) stays changed.
			continue
		}
		var resolved string
		var ok bool
		if w.entries[path] {
			resolved, ok = entryTarget(path)
		} else {
			resolved, ok = links.resolve(path, w.protected)
		}
		if !ok || resolved != attested || w.protected.has(resolved) {
			return true
		}
		if w.entries[path] && isSymlinkEntry(resolved) {
			// Removing a link names the link, not the file it reaches: what
			// the link leads to is judged by the name the gateway read, and
			// a link there that leads to a protected key file is removed
			// like any other link.
			continue
		}
		// Read fresh and complete: a state file made since the proof, or one
		// the walk could not see, must refuse the patch.
		if _, state, complete := ResolveActiveStateIdentity(resolved, w.home); state || !complete {
			return true
		}
	}
	return false
}

// entryTarget is the entry a delete of path removes, as the hook attested it:
// the directory of path followed to where it leads, the final name kept.
func entryTarget(path string) (string, bool) {
	parent, ok := ResolveWriteTarget(filepath.Dir(path))
	if !ok {
		return "", false
	}
	return filepath.Join(parent, filepath.Base(path)), true
}

// isSymlinkEntry reports an entry that is a link itself.
func isSymlinkEntry(entry string) bool {
	info, err := pathLstat(entry)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// stepsUpFromMissingDirectory reports an absolute path that steps up (..) out
// of a directory that does not exist, with no unreadable name on the way to
// it. A link on the way (a working directory reached through a link) is
// followed to where it leads, as the operating system does; the walk of a
// write path cannot cross such a step, because the missing directory may
// become a link before the command runs, and that is the only reason it fails
// for this path. It fails for it still while the directory is missing, and a
// link, a directory or a non-directory made there since ends the walk first.
func stepsUpFromMissingDirectory(path string) bool {
	volume := filepath.VolumeName(path)
	root := volume + string(filepath.Separator)
	current := root
	parts := strings.Split(filepath.ToSlash(strings.TrimPrefix(path, volume)), "/")
	var missing []bool
	for hops := 0; len(parts) > 0; {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
		case "..":
			if n := len(missing); n > 0 {
				if missing[n-1] {
					return true
				}
				missing = missing[:n-1]
			}
			current = filepath.Dir(current)
		default:
			current = filepath.Join(current, part)
			info, err := pathLstat(current)
			switch {
			case os.IsNotExist(err):
				missing = append(missing, true)
			case err != nil || windowsMountPointLink(current, info):
				return false
			case info.Mode()&os.ModeSymlink != 0:
				text, err := pathReadlink(current)
				if hops++; err != nil || text == "" || hops > SystemLinkLimit() {
					return false
				}
				current = filepath.Dir(current)
				if filepath.IsAbs(text) || filepath.VolumeName(text) != "" {
					if filepath.VolumeName(text) != volume {
						return false
					}
					current, missing = root, nil
					text = strings.TrimPrefix(text, volume)
				}
				parts = append(strings.Split(filepath.ToSlash(text), "/"), parts...)
			default:
				missing = append(missing, false)
			}
		}
	}
	return false
}

// incompleteEvidence is the header for a tool call whose write operands
// could not be listed. The gateway must not treat it as complete.
// resolveCopilotCalls describes each call of a Copilot toolCalls envelope as
// a single-call envelope and merges the maps: operand keys are per path,
// TruncatedKey is set when any call's map is incomplete, and PatchCompleteKey
// only when every apply_patch call is complete. A call that is not one fully
// named call, or a merged map over the bounds, is incomplete.
func resolveCopilotCalls(connector, surface, event string, envelope map[string]json.RawMessage, calls []any, watch **PatchTargetWatch) string {
	if len(calls) > MaxWriteTargets {
		return incompleteEvidence("")
	}
	merged := map[string]string{}
	patchCalls, patchComplete := 0, 0
	var cwd string
	_ = json.Unmarshal(envelope["cwd"], &cwd)
	for _, call := range calls {
		name, _, ok := copilotargs.NativeSingleCall([]any{call})
		if !ok {
			return incompleteEvidence(cwd)
		}
		single := make(map[string]json.RawMessage, len(envelope))
		for key, value := range envelope {
			single[key] = value
		}
		raw, err := json.Marshal([]any{call})
		if err != nil {
			return incompleteEvidence(cwd)
		}
		single["toolCalls"] = raw
		body, err := json.Marshal(single)
		if err != nil {
			return incompleteEvidence(cwd)
		}
		encoded := ResolveConnector(connector, surface, event, body)
		if encoded == "" {
			continue
		}
		targets, ok := Decode(encoded)
		if !ok {
			return incompleteEvidence(cwd)
		}
		if isApplyPatchToolName(copilotargs.LocalActionTool(name)) {
			patchCalls++
			if targets[PatchCompleteKey] == "1" {
				patchComplete++
			}
		}
		delete(targets, PatchCompleteKey)
		for key, value := range targets {
			previous, seen := merged[key]
			switch {
			case !seen || previous == value || key == TruncatedKey:
				merged[key] = value
			case key == FileIdentitiesKey:
				merged[key] = previous + "," + value
			case key == ShareBodyUnreadKey:
				merged[key] = mergeShareBodyUnread(previous, value)
			case key == InstructionIdentityKey:
				merged[key] = previous + "\x00" + value
			default:
				return incompleteEvidence(cwd)
			}
		}
	}
	if len(merged) == 0 && patchCalls == 0 {
		return ""
	}
	if patchCalls > 0 && patchComplete == patchCalls && merged[TruncatedKey] == "" {
		merged[PatchCompleteKey] = "1"
	}
	encoded, err := json.Marshal(merged)
	if err != nil || len(encoded) > maxEncodedTargets || len(merged) > 2*MaxWriteTargets+6 {
		return incompleteEvidence(cwd)
	}
	if watch != nil {
		// Every target of every call is watched, taken from the merged map
		// the hook sends: a complete attestation always comes with its watch.
		home, err := os.UserHomeDir()
		if err != nil && merged[PatchCompleteKey] == "1" {
			return incompleteEvidence(cwd)
		}
		*watch = patchTargetWatchOf(merged, home)
	}
	return base64.RawURLEncoding.EncodeToString(encoded)
}

// maxOversizePayloadBytes is the largest payload over MaxPayloadBytes whose
// command oversizeEvidence still looks the links of up.
const maxOversizePayloadBytes = 8 * MaxPayloadBytes

// oversizeEvidence is the map for a payload over MaxPayloadBytes: incomplete,
// and no reader describes it. Its shell command is still looked up as the
// user for a word that reaches a protected file through a link
// (BoundCallReachesProtectedLink, one pass, bounded), so that a managed
// gateway, which cannot follow the links, keeps the block for such a call
// and not for an ordinary one (GAP-0677). A payload past
// maxOversizePayloadBytes, or one that does not parse, carries no directory:
// a managed gateway reads that as not looked up.
func oversizeEvidence(payload []byte) string {
	if len(payload) > maxOversizePayloadBytes {
		return incompleteEvidence("")
	}
	var envelope struct {
		CWD       string                     `json:"cwd"`
		ToolInput map[string]json.RawMessage `json:"tool_input"`
	}
	home, err := os.UserHomeDir()
	if json.Unmarshal(payload, &envelope) != nil || err != nil || !filepath.IsAbs(envelope.CWD) {
		return incompleteEvidence("")
	}
	for _, key := range []string{"command", "cmd"} {
		var command string
		if json.Unmarshal(envelope.ToolInput[key], &command) == nil && command != "" &&
			BoundCallReachesProtectedLink(command, envelope.CWD, home) {
			return incompleteEvidenceKeeping(envelope.CWD, true)
		}
	}
	return incompleteEvidence(envelope.CWD)
}

func incompleteEvidence(cwd string) string {
	return incompleteEvidenceKeeping(cwd, false)
}

// incompleteEvidenceKeeping is incompleteEvidence for a call whose reading
// already found a protected target: the decision is one small fact, and the
// map that gives up its operands for the budget must still carry it, or a
// protected name would read as an unresolved one (GAP-0943, GAP-0151).
func incompleteEvidenceKeeping(cwd string, protectedDecision bool) string {
	targets := map[string]string{TruncatedKey: "1"}
	if cwd != "" && len(cwd) <= MaxWriteTargetPathBytes {
		targets[CWDKey] = cwd
	}
	if protectedDecision {
		targets[ActionDecisionKey] = ProtectedTargetDecision
	}
	encoded, err := json.Marshal(targets)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func unprovenEvidence(cwd, reason, identity string, protectedDecision, backupUnresolved bool) string {
	// The full target map overflowed while adding the class reason or the
	// file-identity evidence. Keep the incomplete-map marker and both facts
	// in the small header.
	targets := map[string]string{CWDKey: cwd, TruncatedKey: "1"}
	if protectedDecision {
		targets[ActionDecisionKey] = ProtectedTargetDecision
	}
	if backupUnresolved {
		targets[BackupUnresolvedKey] = "1"
	}
	if reason != "" {
		targets[UnprovenReasonKey] = reason
	}
	if identity != "" {
		targets[InstructionIdentityKey] = identity
	}
	if unread := shareBodyUnreadFact(); unread != "" {
		targets[ShareBodyUnreadKey] = unread
	}
	encoded, _ := json.Marshal(targets)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func jsonString(value string) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}

// Decode accepts only the bounded client evidence format.
func Decode(value string) (map[string]string, bool) {
	if value == "" || len(value) > MaxHeaderValueBytes {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, false
	}
	var targets map[string]string
	if json.Unmarshal(data, &targets) != nil || len(targets) > 2*MaxWriteTargets+7 ||
		(targets[TruncatedKey] != "" && targets[TruncatedKey] != "1") ||
		(targets[BudgetKey] != "" && (targets[BudgetKey] != "1" || targets[TruncatedKey] != "1")) ||
		(targets[OmittedPlainKey] != "" && targets[BudgetKey] != "1") ||
		(targets[PatchCompleteKey] != "" && targets[PatchCompleteKey] != "1") ||
		(targets[ActionDecisionKey] != "" && targets[ActionDecisionKey] != ProtectedTargetDecision) ||
		(targets[NoDereferenceTouchSafeKey] != "" && targets[NoDereferenceTouchSafeKey] != "1") ||
		(targets[BackupUnresolvedKey] != "" && targets[BackupUnresolvedKey] != "1") ||
		(targets[DotDotWalkUnresolvedKey] != "" && targets[DotDotWalkUnresolvedKey] != "1") ||
		(targets[LinksStableKey] != "" && targets[LinksStableKey] != "1") ||
		!validShareBodyUnreadFact(targets[ShareBodyUnreadKey]) ||
		(targets[UnprovenReasonKey] != "" && UnprovenWriteTitle(targets[UnprovenReasonKey]) == "") {
		return nil, false
	}
	for key, finding := range targets {
		if strings.HasPrefix(key, ProjectSkillRootVerifiedPrefix) {
			root := strings.TrimPrefix(key, ProjectSkillRootVerifiedPrefix)
			if !filepath.IsAbs(root) || len(root) > MaxWriteTargetPathBytes || finding != "1" {
				return nil, false
			}
			continue
		}
		if strings.HasPrefix(key, ProjectSkillSelectedPrefix) {
			dir := strings.TrimPrefix(key, ProjectSkillSelectedPrefix)
			if !filepath.IsAbs(dir) || len(dir) > MaxWriteTargetPathBytes || !projectSkillFactName(finding) {
				return nil, false
			}
			continue
		}
		if !strings.HasPrefix(key, ProjectSkillRootUnverifiedPrefix) {
			continue
		}
		root := strings.TrimPrefix(key, ProjectSkillRootUnverifiedPrefix)
		if !filepath.IsAbs(root) || len(root) > MaxWriteTargetPathBytes ||
			(finding != ProjectSkillRootOutsideProfile && finding != ProjectSkillRootSharedWritable &&
				finding != ProjectSkillRootUnreadable && finding != ProjectSkillManifestLinked) {
			return nil, false
		}
	}
	if value, present := targets[InstructionIdentityKey]; present {
		for _, identity := range strings.Split(value, "\x00") {
			if !filepath.IsAbs(identity) || len(identity) > MaxWriteTargetPathBytes {
				return nil, false
			}
		}
	}
	if value, present := targets[FileIdentitiesKey]; present {
		for _, identity := range strings.Split(value, ",") {
			if !validFileIdentity(identity) {
				return nil, false
			}
		}
	}
	if _, present := targets[StartupFilesKey]; present {
		if _, ok := StartupFiles(targets); !ok {
			return nil, false
		}
	}
	if _, present := targets[ReachedInstructionsKey]; present {
		if _, _, ok := ReachedInstructions(targets); !ok {
			return nil, false
		}
	}
	for key, value := range targets {
		if strings.HasPrefix(key, WriteIdentityPrefix) &&
			(!filepath.IsAbs(strings.TrimPrefix(key, WriteIdentityPrefix)) ||
				len(key) > MaxWriteTargetPathBytes+len(WriteIdentityPrefix) || !validFileIdentity(value)) {
			return nil, false
		}
		if strings.HasPrefix(key, LoadedIdentityPrefix) &&
			(!filepath.IsAbs(strings.TrimPrefix(key, LoadedIdentityPrefix)) || !validFileIdentity(value)) {
			return nil, false
		}
		if strings.HasPrefix(key, DirectoryFactPrefix) && value != "?" && !filepath.IsAbs(value) {
			return nil, false
		}
		if strings.HasPrefix(key, WalkFactPrefix) &&
			(!strings.HasPrefix(strings.TrimPrefix(key, WalkFactPrefix), "/") || !strings.HasPrefix(value, "/")) {
			return nil, false
		}
		if strings.HasPrefix(key, SourceLinkFactPrefix) && (value != "0" && value != "1" && value != "?") {
			return nil, false
		}
		if strings.HasPrefix(key, TarPlainFactPrefix) &&
			(value != "1" || !filepath.IsAbs(strings.TrimPrefix(key, TarPlainFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, CdEnterableFactPrefix) &&
			(value != "1" || !filepath.IsAbs(strings.TrimPrefix(key, CdEnterableFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, SourceLinksFactPrefix) {
			if _, ok := decodeSourceLinks(value); !ok || !filepath.IsAbs(strings.TrimPrefix(key, SourceLinksFactPrefix)) {
				return nil, false
			}
		}
		if strings.HasPrefix(key, OpaqueScopeFactPrefix) && (value != "0" && value != "c" ||
			!filepath.IsAbs(strings.TrimPrefix(key, OpaqueScopeFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, InPlaceEntryFactPrefix) && (!filepath.IsAbs(value) ||
			!filepath.IsAbs(strings.TrimPrefix(key, InPlaceEntryFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, LinkTextFactPrefix) && (!filepath.IsAbs(value) ||
			!filepath.IsAbs(strings.TrimPrefix(key, LinkTextFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, ReplacedLinkFactPrefix) && (value != "1" ||
			!filepath.IsAbs(strings.TrimPrefix(key, ReplacedLinkFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, GlobFactPrefix) && (value != "0" && value != "1" ||
			!filepath.IsAbs(strings.TrimPrefix(key, GlobFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, GlobCapFactPrefix) && (value != "1" ||
			!filepath.IsAbs(strings.TrimPrefix(key, GlobCapFactPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, CopySourceGlobFactPrefix) {
			position, dir, ok := strings.Cut(strings.TrimPrefix(key, CopySourceGlobFactPrefix), ":")
			if !ok || !filepath.IsAbs(dir) || position == "" ||
				strings.Trim(position, "0123456789") != "" {
				return nil, false
			}
			if _, ok := decodeCopySourceGlobFact(value); !ok {
				return nil, false
			}
		}
		if strings.HasPrefix(key, GlobLoopCopyFactPrefix) {
			position, dir, ok := strings.Cut(strings.TrimPrefix(key, GlobLoopCopyFactPrefix), ":")
			if !ok || !filepath.IsAbs(dir) || position == "" ||
				strings.Trim(position, "0123456789") != "" {
				return nil, false
			}
			if _, ok := decodeGlobLoopCopyFact(value); !ok {
				return nil, false
			}
		}
		if strings.HasPrefix(key, StateRootSiblingsPrefix) && (value != "0" && value != "1" ||
			!filepath.IsAbs(strings.TrimPrefix(key, StateRootSiblingsPrefix))) {
			return nil, false
		}
		if strings.HasPrefix(key, StateTreeNamePrefix) {
			root, test, cut := strings.Cut(strings.TrimPrefix(key, StateTreeNamePrefix), "\x00")
			if !cut || !filepath.IsAbs(root) || test == "" || test[0] != 'i' && test[0] != 'c' ||
				value != "0" && value != "1" {
				return nil, false
			}
		}
	}
	return targets, true
}

// RawDotDotOperand keeps the shell spelling when a link can precede "..":
// the operand when it is absolute, else the operand joined to cwd with one
// separator, uncleaned. It is the key the hook client lists its walk under
// and a managed gateway asks by, so it reads no file: OperandPath applies a
// dot-dot step where this process reads the folder in front of it as a
// plain directory (rel-1-0-10:GAP-1648), and a client that reads the home
// would key a clean spelling that a gateway that cannot read it never asks
// for (rel-1-0-10:GAP-2294).
func RawDotDotOperand(value, cwd string) (string, bool) {
	if !strings.Contains(filepath.ToSlash(value), "/../") || strings.ContainsAny(value, "*?[]$`~") || !filepath.IsAbs(cwd) {
		return "", false
	}
	return operandRawSpelling(value, cwd), true
}

// RawDotDotOperandForFact uses the native drive path for a Git Bash mount
// spelling before the raw walk. A /c path in PowerShell has different
// meaning, so only a POSIX path fact may use this conversion.
func RawDotDotOperandForFact(candidate actionfacts.PathFact, cwd string) (string, bool) {
	value := candidate.Value
	if runtime.GOOS == "windows" && candidate.Flavor == actionfacts.PathFlavorPOSIX {
		value = actionfacts.MSYSDrivePath(value)
	}
	return RawDotDotOperand(value, cwd)
}

// operandRawSpelling is an operand with every dot-dot step kept: the operand
// when it is absolute or cwd is not, else the operand joined to cwd with one
// separator, uncleaned.
func operandRawSpelling(name, cwd string) string {
	if filepath.IsAbs(name) || !filepath.IsAbs(cwd) {
		return name
	}
	return cwd + string(filepath.Separator) + name
}

// pathFactIsNativeWrite reports whether a path fact is the target of a write
// that a file tool or an apply_patch command makes itself: every path of a
// typed file-tool call, and a path of an apply_patch command. No other
// command is part of the class.
func pathFactIsNativeWrite(tool string, candidate actionfacts.PathFact, commands []actionfacts.CommandFact) bool {
	if actionfacts.PathTool(tool) {
		return true
	}
	for _, command := range commands {
		if command.ID == candidate.CommandID {
			return command.Executable == "apply_patch"
		}
	}
	return false
}

func pathFactIsRedirect(candidate actionfacts.PathFact, commands []actionfacts.CommandFact) bool {
	for _, command := range commands {
		if command.ID != candidate.CommandID {
			continue
		}
		for _, redirect := range command.Redirects {
			if redirect.Access == candidate.Access && !redirect.Expands &&
				(redirect.Target == candidate.Value || redirect.Target == candidate.Normalized) {
				return true
			}
		}
	}
	return false
}

// movedOntoLinkEntries lists the destinations of a plain move (mv, with
// no write, append or copy in the same command) that are an existing
// symbolic link to a file or a dangling one: rename(2) replaces the link
// entry and leaves the file it names untouched, so mv a.txt c with c a
// user link to ~/.defenseclaw/config.yaml writes c, not the state file
// (GAP-2558). A managed gateway behind ProtectHome judges the move from
// the client map, which otherwise followed the final link. A destination
// that another writer of the command also names (cp, a redirect), a
// trailing separator, a link to a directory (the move lands inside it,
// unless mv -T replaces it, GAP-2559) or a link whose target cannot be
// read is not listed.
func movedOntoLinkEntries(facts actionfacts.Facts) map[string]bool {
	return movedOntoLinkEntriesOf(PlainMoveDestinations(facts), noTargetMoveDestinations(facts))
}

// movedOntoLinkEntriesOf is movedOntoLinkEntries for a list of plain move
// destinations; noTarget are those an mv -T replaces as an entry.
func movedOntoLinkEntriesOf(destinations, noTarget map[string]bool) map[string]bool {
	var out map[string]bool
	for path := range destinations {
		info, err := pathLstat(path)
		if err != nil || !replaceableMoveLink(path, info, noTarget[path]) {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[path] = true
	}
	return out
}

// deletedFileEntries lists the absolute names a typed file tool or a patch
// deletes (Delete File), without a trailing separator. With patchCommandOnly
// (a shell call) only the deletes of an apply_patch command are listed.
func deletedFileEntries(facts actionfacts.Facts, patchCommandOnly bool) map[string]bool {
	var out map[string]bool
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessDelete || strings.HasSuffix(candidate.Value, "/") {
			continue
		}
		if patchCommandOnly && !applyPatchCommandOwns(facts, candidate) {
			continue
		}
		path := candidate.Resolved
		if path == "" {
			path = candidate.Normalized
		}
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "*?[]$\x60") {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[filepath.Clean(path)] = true
	}
	return out
}

// applyPatchCommandOwns reports whether a path fact belongs to an apply_patch
// command of the action.
func applyPatchCommandOwns(facts actionfacts.Facts, candidate actionfacts.PathFact) bool {
	for _, command := range facts.Commands {
		if command.ID == candidate.CommandID {
			return command.Executable == "apply_patch"
		}
	}
	return false
}

// PlainMoveDestinations lists, from the facts alone, the absolute move
// destinations of a plain mv (complete argv, no write, append or copy
// operation in the same command, no trailing separator) that no other
// writer of the action names.
func PlainMoveDestinations(facts actionfacts.Facts) map[string]bool {
	moved := map[string]bool{}
	written := map[string]bool{}
	for _, candidate := range facts.Paths {
		if candidate.Access != actionfacts.PathAccessWrite && candidate.Access != actionfacts.PathAccessAppend {
			continue
		}
		path := candidate.Resolved
		if path == "" {
			path = candidate.Normalized
		}
		if path = PlainMovePath(path); !filepath.IsAbs(path) {
			continue
		}
		value := filepath.ToSlash(candidate.Value)
		plainMove := candidate.Access == actionfacts.PathAccessWrite &&
			!strings.HasSuffix(value, "/") && !strings.HasSuffix(value, "/.") &&
			!pathFactIsRedirect(candidate, facts.Commands)
		if plainMove {
			plainMove = false
			for _, command := range facts.Commands {
				if command.ID == candidate.CommandID {
					// A runtime-expanded word (mv $SRC c) can change the
					// operands and options, so only a complete argv is a
					// plain move (GAP-2477 K03).
					plainMove = command.ArgvComplete &&
						slices.Contains(command.Operations, actionfacts.OperationMove) &&
						!slices.Contains(command.Operations, actionfacts.OperationWrite) &&
						!slices.Contains(command.Operations, actionfacts.OperationAppend) &&
						!slices.Contains(command.Operations, actionfacts.OperationCopy)
					break
				}
			}
		}
		if plainMove {
			moved[path] = true
		} else {
			written[path] = true
		}
	}
	for path := range written {
		delete(moved, path)
	}
	return moved
}

// Programs that create a link from their operands: ln and link always, cp
// with --link or --symbolic-link. mv and rename move a link to another name;
// cd changes what a relative link operand denotes. A multicall binary runs
// its first operand as the program. Archive, copy, and sync tools can
// preserve or extract links whose names this package cannot list.
var (
	linkPrograms      = []string{"ln", "gln", "link", "glink"}
	copyPrograms      = []string{"cp", "gcp"}
	renamePrograms    = []string{"mv", "gmv", "rename"}
	cdPrograms        = []string{"cd", "pushd", "popd"}
	multicallPrograms = []string{"busybox", "toybox"}
	archivePrograms   = []string{"rsync", "cpio", "bsdcpio", "pax", "tar", "gtar", "bsdtar", "unzip", "7z", "7za", "7zr", "jar", "ditto"}
	copyLinkOption    = lazyregexp.New(`(?:^|\s)(?:-[A-Za-z]*[ls][A-Za-z]*|--(?:link|symbolic-link))(?:[\s=]|$)`)
	// opaqueLink is a link that an interpreter, PowerShell or a Windows tool
	// creates from text this package does not evaluate.
	opaqueLink = regexp.MustCompile(`(?i)\bos\.(?:sym)?link\s*\(|\.(?:hardlink_to|symlink_to|link_to)\s*\(|` +
		`\bfs(?:\.promises)?\.(?:sym)?link(?:sync)?\s*\(|\bmklink\b|\bfsutil(?:\.exe)?\s+hardlink\b|` +
		`-itemtype\s+['"]?(?:hardlink|symboliclink|junction)\b|\bcreate(?:symbolic|hard)link\b`)
)

// linkAlias is a name that a link created by the command gives to target.
// text is the target a relative symbolic link stores, read from the link
// directory, so a move of the link names another target; it is empty when
// the target does not depend on where the link sits.
type linkAlias struct{ name, target, text string }

// shellLinks are the links one shell command creates. known is false when
// link names or operands are dynamic or an archive can extract links. opaque
// identifies a possible unreadable link; a dynamic program word alone keeps
// the older per-user behavior (GAP-1523).
type shellLinks struct {
	aliases []linkAlias
	known   bool
	// unread: a link operation was not read (unknown), as opposed to links
	// that are unknown only inside copy or archive scopes.
	unread       bool
	opaque       bool
	relative     bool // a link operand is relative to the working directory
	globalOpaque bool
	// cdOnlyGlobal marks a global hold caused only by a directory change
	// whose fixed absolute copy scope could not be placed. Absolute writes
	// outside that scope do not move with cd.
	cdOnlyGlobal bool
	// cdScopes: the scopes follow a static top-level directory change that
	// the statement walk placed them after. Every write is opaque but the own
	// destination of a placed copy, which that walk places too (GAP-2579).
	cdScopes bool
	// cdFrom and cdDirs: with cdScopes, the starting directory and every
	// directory a top-level statement may stand in. A write is read against
	// the scopes from each of them (rel-1-0-6:GAP-0260).
	cdFrom string
	cdDirs []string
	// scopedMoves: destinations of plain mv calls that land directly in an
	// opaque scope and can only rename an entry there (scopedMoveSafe).
	scopedMoves            map[string]bool
	opaqueScopes           []opaqueScope
	copyDestinations       []string
	placedCopyDestinations []string // copy destinations placed by the statement walk
	// copyEnds: the end offset of the copy call that wrote a destination,
	// when that call is a plain top-level statement of a ; / && / || list
	// (runs once, in order), else -1. globalCopyAt: the offsets of the copy
	// calls that opened an unbounded copy scope; globalOther: an unbounded
	// opaque reading with any other cause. A copy that has finished before
	// every unbounded copy scope opens cannot be redirected by the links that
	// scope may make (GAP-2585).
	copyEnds     map[string]int
	globalCopyAt []int
	globalOther  bool
	callAt       int
	// renames, cds and copyScopes are the facts of the command that decide
	// at the end whether its links stay known; a caller reading a nested
	// literal shell body carries them out to its own links (GAP-2526).
	renames, cds bool
	copyScopes   []string
	// movesStable: the renames were followed and the disk walks read
	// every link away from state on this view of the disk (LinksStableKey).
	movesStable bool
	// renameOps are the static mv calls; wrappedCds is a directory change
	// that only a wrapper or a nested shell runs (GAP-2532, GAP-2533).
	renameOps  []renameOp
	wrappedCds bool
	// scopeAt is the offset of the call the top-level walk reads, -1
	// outside that walk; addOpaqueScope records it with each scope.
	scopeAt int
	// findMoves are the find -exec mv calls read as moves (GAP-2533).
	findMoves []findMove
	// linkTexts are the source texts of the link calls (RV-c4-1).
	linkTexts []string
	// linkNameOnly: the names of link calls placed in the starting directory
	// ahead of every directory change, that the rest of the command only
	// enters with cd. The disk walks of a nested directory change could not
	// clear the links (a large linked tree, a link to the home), which makes
	// every write opaque; the link call's own name is placed where it is
	// written, so it is not (GAP-0091).
	linkNameOnly map[string]bool
}

// merge adds the links a nested literal shell body makes.
func (l *shellLinks) merge(inner shellLinks) {
	l.aliases = append(l.aliases, inner.aliases...)
	l.known = l.known && inner.known
	l.unread = l.unread || inner.unread
	l.opaque = l.opaque || inner.opaque
	l.relative = l.relative || inner.relative
	l.globalOpaque = l.globalOpaque || inner.globalOpaque
	l.globalOther = l.globalOther || inner.globalOpaque
	for _, scope := range inner.opaqueScopes {
		// The offsets of a body are not offsets of this command.
		scope.at = -1
		l.opaqueScopes = append(l.opaqueScopes, scope)
	}
	l.copyDestinations = append(l.copyDestinations, inner.copyDestinations...)
	l.placedCopyDestinations = append(l.placedCopyDestinations, inner.placedCopyDestinations...)
	for _, destination := range inner.copyDestinations {
		l.noteCopyEnd(destination, -1)
	}
	l.linkTexts = append(l.linkTexts, inner.linkTexts...)
}

// literalShellBody returns the body of a POSIX shell called as sh -c BODY with
// only fixed options, every word static and no positional words after the
// body, when the body itself parses. Anything else returns "".
func literalShellBody(program string, words []string, static []bool) string {
	if !posixShellProgram(program) || slices.Contains(static, false) {
		return ""
	}
	body, ok := shellCommandBodyIndex(words)
	if !ok || body != len(words)-1 {
		return ""
	}
	if _, parsed := parseShell(words[body]); !parsed {
		return ""
	}
	return words[body]
}

// bodyOnlyChangesDirectory reports that the only directory change of command
// is inside the literal shell body of call: nothing else in the command moves
// the directory before it, so the body is read from the starting directory and
// its own cd statements are placed by its own statement walk (GAP-2602).
func bodyOnlyChangesDirectory(command string, call *syntax.CallExpr) bool {
	from, to := call.Pos().Offset(), call.End().Offset()
	if from > to || to > uint(len(command)) {
		return false
	}
	return !tactics.RunsProgram(command[:from]+" "+command[to:], cdPrograms...)
}

func (l shellLinks) copyDestinationCount(path string) int {
	count := 0
	for _, destination := range l.copyDestinations {
		if destination == path {
			count++
		}
	}
	return count
}

// placedCopyDestination reports path is the destination of a copy, or,
// after placed directory changes, the start-directory spelling of one the
// statement walk placed in another directory (rel-1-0-6:GAP-0292).
func (l shellLinks) placedCopyDestination(path string) bool {
	if slices.Contains(l.copyDestinations, path) {
		return true
	}
	if !l.cdScopes {
		return false
	}
	rel, err := filepath.Rel(l.cdFrom, path)
	if err != nil {
		return false
	}
	for _, dir := range l.cdDirs {
		if l.copyDestinationCount(filepath.Join(dir, rel)) == 1 {
			return true
		}
	}
	return false
}

// readScopedMoves fills scopedMoves: a plain mv (one source, no backup, no
// target directory option) whose destination is a direct entry of an
// opaque scope, whose source is not under a scope below its root, and
// whose source name is no protected file name, a dot name or a name with
// an extension. rename(2) replaces a link at the destination or moves the
// entry into the directory it names under the source name, so such a move
// writes no protected file: tar -C /tmp -xzf x.tgz && mv /tmp/d /tmp/d2
// (rel-1-0-6:GAP-0292). Any other move keeps the opaque reading.
func (l *shellLinks) readScopedMoves(ops []renameOp, command, cwd, home string, cds bool) {
	if l.globalOpaque || len(l.opaqueScopes) == 0 || cds || len(ops) == 0 {
		return
	}
	// Every other write of the command, as the write readings list it (they
	// do not list a mv destination): a destination any of them names, or
	// whose word the command spells twice, is not the move's own write
	// alone (a write before the move, or after one that failed).
	writes, _, _ := ShellWriteOperands(command, cwd, home)
	writes = append(writes, LiteralWriteOperands(command, cwd, home)...)
	writeCount := func(path string) int {
		count := 0
		for _, write := range writes {
			if OperandPath(write, cwd) == path {
				count++
			}
		}
		return count
	}
	moveCount := func(path string) int {
		count := 0
		for _, op := range ops {
			if op.dest != "" && absolutePath(op.dest, op.wd) == path {
				count++
			}
		}
		return count
	}
	strictlyInScope := func(path string) bool {
		for _, scope := range l.opaqueScopes {
			if rest, under := cutPathPrefix(path, scope.path); under && rest != "" {
				return true
			}
		}
		return false
	}
	for _, op := range ops {
		if len(op.sources) != 1 || op.backup || op.optioned || op.targetDir != "" || op.dest == "" ||
			dotDotComponent(op.dest) || dotDotComponent(op.sources[0]) {
			continue
		}
		dest := absolutePath(op.dest, op.wd)
		if moveCount(dest) != 1 || writeCount(dest) > 0 || strings.Count(command, op.dest) != 1 {
			continue
		}
		source := absolutePath(op.sources[0], op.wd)
		name := filepath.Base(source)
		if !scopedMoveName(name) || strictlyInScope(filepath.Dir(dest)) || strictlyInScope(filepath.Dir(source)) {
			continue
		}
		covered := false
		for _, scope := range l.opaqueScopes {
			if pathAtOrUnder(dest, scope.path) {
				covered = true
			}
			if pathAtOrUnder(scope.path, dest) {
				// The destination is a scope root or above one: the source
				// lands under it, where the scope may hold a link.
				covered = false
				break
			}
		}
		if covered {
			if l.scopedMoves == nil {
				l.scopedMoves = make(map[string]bool)
			}
			l.scopedMoves[dest] = true
		}
	}
}

// scopedMoveName reports a source name that a move into a directory an
// archive linked cannot turn into a protected file: no dot name, no
// extension, and no authorized-keys or SSH control file name.
func scopedMoveName(name string) bool {
	if name == "" || strings.Contains(name, ".") {
		return false
	}
	// Folded on every OS: on macOS and Windows a case variant is the file.
	for _, protected := range append(AuthorizedKeysFiles[:], SSHControlFiles[:]...) {
		if strings.EqualFold(name, protected) {
			return false
		}
	}
	return true
}

// sameFolderNameLinks reports links and moves that make and rename only
// entries of plain names: every link name, every link text, every move
// source and destination is one path component that scopedMoveName accepts
// (no dot, no authorized-keys or SSH control file name), and no move keeps
// a backup or names a target folder. Such a link points at a sibling of its
// own entry under a plain name, in whatever folder an unplaced cd (cd $W)
// left it, and a move keeps it in that folder or moves it, under its plain
// name, into an existing folder of a plain name. A write through it reaches
// the file the sibling name reaches written directly there, which the walk
// judges in the folder it places the call in; and no entry the command makes
// or renames is a protected name (rel-1-0-10:GAP-0571). A link text with a
// separator, a dot or a protected name, an absolute text, and a move of any
// other shape keep the opaque reading.
//
// A link text with an extension (ln -s f.txt lk1) is read the same way when
// nothing in the command writes through a link (linkEntryOnlyWrites: its only
// writes are ln, mv and rm, which make, rename and remove the entry itself):
// the text is then never written, whatever folder it names (GAP-0571 cert
// L67 row). A command that writes through such a link keeps the opaque
// reading: a dotted text in an unplaced folder may be a DefenseClaw state or
// agent hook config file.
func (l shellLinks) sameFolderNameLinks(ops []renameOp, file *syntax.File, home string) bool {
	if len(l.aliases) == 0 {
		return false
	}
	plain := func(name string) bool {
		return !strings.ContainsAny(name, "/\\") && scopedMoveName(name)
	}
	entryOnly := -1
	for _, alias := range l.aliases {
		if !plain(filepath.Base(alias.name)) {
			return false
		}
		if plain(alias.text) {
			continue
		}
		if entryOnly < 0 {
			entryOnly = 0
			if linkEntryOnlyWrites(file, home) {
				entryOnly = 1
			}
		}
		if entryOnly == 0 || !sameFolderLinkText(alias.text) {
			return false
		}
	}
	for _, op := range ops {
		if op.backup || op.targetDir != "" || !plain(op.dest) {
			return false
		}
		for _, source := range op.sources {
			if !plain(source) {
				return false
			}
		}
	}
	return true
}

// sameFolderLinkText reports a link text that names a sibling entry of the
// link under one component: no separator, no leading dot (a dot file of the
// home such as .bashrc), not a protected name, and with its extension taken
// off, a name scopedMoveName accepts (rel-1-0-10:GAP-0571).
func sameFolderLinkText(text string) bool {
	if text == "" || strings.HasPrefix(text, ".") || strings.ContainsAny(text, "/\\") {
		return false
	}
	for _, protected := range append(AuthorizedKeysFiles[:], SSHControlFiles[:]...) {
		if strings.EqualFold(text, protected) {
			return false
		}
	}
	return scopedMoveName(strings.ReplaceAll(text, ".", ""))
}

// linkEntryOnlyWrites reports a command whose every statement that may write
// (actionStmtMayWrite) is a static ln, mv or rm call with no redirect, and
// whose rm operands are plain literal words (no separator: rm -r lk/ would
// remove what a directory link points at). Those programs act on the entry
// they name, a link itself included, and never write through it
// (rel-1-0-10:GAP-0571).
func linkEntryOnlyWrites(file *syntax.File, home string) bool {
	if file == nil {
		return false
	}
	only := true
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !only || !ok || !actionStmtMayWrite(stmt, home) {
			return only
		}
		call, isCall := stmt.Cmd.(*syntax.CallExpr)
		if !isCall || len(call.Args) == 0 || len(stmt.Redirs) != 0 {
			only = false
			return false
		}
		program, known := staticProgramWord(call.Args[0], home)
		switch programBase(program) {
		case "ln", "mv":
		case "rm":
			for _, arg := range call.Args[1:] {
				if lit := arg.Lit(); lit == "" || strings.ContainsAny(lit, "/\\") {
					only = false
				}
			}
		default:
			only = false
		}
		only = only && known
		return only
	})
	return only
}

// dotDotComponent reports a path word with a .. component: the move then
// passes through a name the archive may have made a link, so the write
// operand keeps the raw spelling (OperandPath) that the scope reading
// walks.
func dotDotComponent(word string) bool {
	for _, part := range strings.FieldsFunc(word, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

// placedShellBody reports a literal shell body with no directory change of
// its own whose call the statement walk placed in one directory, ahead of
// any wrapper that moves it (cd p && sh -c "ln -s a b && cp -a b c").
func placedShellBody(body string, linkDirsKnown bool, linkDirs map[*syntax.CallExpr][]string, call *syntax.CallExpr, callDirs []string, movedDir string) bool {
	_, placed := linkDirs[call]
	return linkDirsKnown && placed && len(callDirs) == 1 && movedDir == "" && !tactics.RunsProgram(body, cdPrograms...)
}

// unknown marks the links unknown, and opaque when a link may be created.
func (l *shellLinks) unknown(opaque bool) {
	l.known = false
	l.unread = true
	l.opaque = l.opaque || opaque
	l.globalOpaque = l.globalOpaque || opaque
	l.globalOther = l.globalOther || opaque
}

// noteCopyEnd records where the copy that writes destination ends; end is
// -1 when the call may run more than once or out of order.
func (l *shellLinks) noteCopyEnd(destination string, end int) {
	if l.copyEnds == nil {
		l.copyEnds = map[string]int{}
	}
	if _, seen := l.copyEnds[destination]; seen {
		end = -1
	}
	l.copyEnds[destination] = end
}

// globalCopyScopesAfter reports an unbounded opaque reading that only copy
// calls starting after the copy writing ownCopy opened.
func (l shellLinks) globalCopyScopesAfter(ownCopy string) bool {
	end, ok := l.copyEnds[ownCopy]
	if !ok || end < 0 || l.globalOther || len(l.globalCopyAt) == 0 {
		return false
	}
	for _, at := range l.globalCopyAt {
		if at < end {
			return false
		}
	}
	return true
}

type opaqueScope struct {
	path         string
	copy         bool
	childrenOnly bool
	anchored     bool // a static absolute destination independent of cd
	// at is the offset of the call of the top-level walk that opened the
	// scope, or -1 when that order is not known (a nested body, the end
	// checks).
	at int
}

// loopCopyWords reads a copy in a for loop body whose only words that are
// not static spell the loop name of boundedLoopIteratorWords: it runs once
// per name, each a static copy. A copy that keeps or makes no link in its
// first pass keeps none in any, as the names are plain words in the same
// places; it is read as that pass, and the destination of every pass is a
// copy destination (rel-1-0-10:GAP-0839). Any other copy keeps its words.
func (l *shellLinks) loopCopyWords(args []*syntax.Word, words []string, static []bool, loopWords map[*syntax.Word]loopIteratorWord, dirs []string) ([]string, []bool) {
	if len(loopWords) == 0 || len(args) != len(words) {
		return words, static
	}
	var loop *syntax.ForClause
	passes := 0
	for i := 1; i < len(args); i++ {
		if static[i] {
			continue
		}
		word, ok := loopWords[args[i]]
		if !ok || loop != nil && word.loop != loop {
			return words, static
		}
		loop, passes = word.loop, len(word.values)
	}
	if loop == nil || passes == 0 {
		return words, static
	}
	pass := func(n int) ([]string, []bool) {
		passWords, passStatic := slices.Clone(words), slices.Clone(static)
		for i := 1; i < len(args); i++ {
			if !static[i] {
				passWords[i], passStatic[i] = loopWords[args[i]].values[n], true
			}
		}
		return passWords, passStatic
	}
	first, firstStatic := pass(0)
	if option, dynamic := copyLinkOptions(args[1:], first[1:], firstStatic[1:]); option || dynamic ||
		copyPreservesLinks(first[1:], firstStatic[1:]) {
		return words, static
	}
	for n := 1; n < passes; n++ {
		passWords, passStatic := pass(n)
		for _, dir := range dirs {
			if destination := cpDestination(passWords[1:], passStatic[1:], dir); destination != "" {
				l.copyDestinations = append(l.copyDestinations, destination)
				l.noteCopyEnd(destination, -1)
			}
		}
	}
	return first, firstStatic
}

// shellBodyRunsInForeground reports a shell body with no background or
// coprocess statement: it has ended when its call returns.
func shellBodyRunsInForeground(body string) bool {
	file, ok := parseShell(body)
	if !ok {
		return false
	}
	foreground := true
	syntax.Walk(file, func(node syntax.Node) bool {
		if stmt, isStmt := node.(*syntax.Stmt); isStmt && (stmt.Background || stmt.Coprocess) {
			foreground = false
		}
		if _, isCoproc := node.(*syntax.CoprocClause); isCoproc {
			foreground = false
		}
		return foreground
	})
	return foreground
}

// scopesAfter reports that every opaque scope was opened by a call of the
// top-level walk that starts after end: a directory change that ended
// before then cannot place a write in one (rel-1-0-10:GAP-0839).
func (l shellLinks) scopesAfter(end int) bool {
	if end < 0 {
		return false
	}
	for _, scope := range l.opaqueScopes {
		if scope.at < end {
			return false
		}
	}
	return true
}

// unknownIn confines an archive to its destination directory.
func (l *shellLinks) unknownIn(scope string) {
	l.addOpaqueScope(scope, false)
}

// unknownInChildren holds links copied under a directory without treating
// the destination directory entry itself as a link.
func (l *shellLinks) unknownInChildren(scope string) {
	l.addOpaqueScope(scope, false)
	if scope != "" {
		l.opaqueScopes[len(l.opaqueScopes)-1].childrenOnly = true
	}
}

func (l *shellLinks) unknownCopyIn(scope string) {
	l.addOpaqueScope(scope, true)
}

func (l *shellLinks) addOpaqueScope(scope string, copyScope bool) {
	l.known = false
	l.opaque = true
	if scope == "" {
		l.globalOpaque = true
		if copyScope && l.callAt >= 0 {
			l.globalCopyAt = append(l.globalCopyAt, l.callAt)
		} else {
			l.globalOther = true
		}
		return
	}
	l.opaqueScopes = append(l.opaqueScopes, opaqueScope{path: filepath.Clean(scope), copy: copyScope, at: l.scopeAt})
}

func (l shellLinks) opaqueTarget(path string) bool {
	return l.opaqueTargetExceptCopy(path, "")
}

// opaqueTargetExceptCopy excludes only the copy operation's own destination
// scope. An archive or another operation covering that path still wins.
func (l shellLinks) opaqueTargetExceptCopy(path, ownCopy string) bool {
	return l.opaqueTargetWithFacts(path, ownCopy, nil)
}

// opaqueScopeFact is the OpaqueScopeFactPrefix value for path, or "" when a
// scope covers it or its walk is incomplete. A unique copy destination gets
// "c" even when the client found no opaque scope: a managed gateway may have
// retained an archive scope that it could not independently clear.
func (l shellLinks) opaqueScopeFact(path string) string {
	switch {
	case !l.opaqueTarget(path):
		if !l.opaque && l.copyDestinationCount(path) == 1 {
			return "c"
		}
		return "0"
	case !l.opaqueTargetExceptCopy(path, path):
		return "c"
	}
	return ""
}

// opaqueTargetWithFacts is opaqueTargetExceptCopy for a caller that may not
// see every component of path. facts is the hook client's evidence map; its
// opaque-scope fact replaces only an incomplete walk.
func (l shellLinks) opaqueTargetWithFacts(path, ownCopy string, facts map[string]string) bool {
	ownArg := ownCopy
	// A second copy to the same name may follow a link created by the first.
	// Only one copy statement can claim the own-destination exemption.
	if ownCopy != "" {
		count := 0
		for _, destination := range l.copyDestinations {
			if destination == ownCopy {
				count++
			}
		}
		if count != 1 {
			ownCopy = ""
		}
	}
	if !l.opaque {
		return false
	}
	if l.linkNameOnly[filepath.Clean(path)] {
		return false
	}
	if !l.globalOpaque && l.scopedMoves[path] {
		return false
	}
	if l.globalOpaque && ownCopy != "" && ownCopy == path && l.globalCopyScopesAfter(ownCopy) {
		if len(l.opaqueScopes) == 0 {
			return false
		}
	} else if l.globalOpaque || len(l.opaqueScopes) == 0 {
		return true
	}
	names := []string{path}
	if l.cdScopes && (ownCopy == "" || ownCopy != path) {
		// After a directory change a relative write may land in a scope
		// under another name, so the operand is also read as written in
		// every directory a statement may stand in: cd p && tar -C build
		// -xf x; echo hi > report.txt writes no scope, cd build && tar -C .
		// -xf x; echo hi > report.txt may (rel-1-0-6:GAP-0260).
		rel, err := filepath.Rel(l.cdFrom, path)
		if len(l.cdDirs) == 0 || err != nil {
			return true
		}
		for _, dir := range l.cdDirs {
			if name := filepath.Join(dir, rel); name != path && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	for i, name := range names {
		forms, complete := writePathForms(name, 0)
		if !complete {
			// The user's walk of the same operand stands in for one this
			// process cannot finish; the scope check below still sees the
			// name itself. That walk read every placement of the operand,
			// so only its "0" answers for another directory.
			fact := facts[OpaqueScopeFactPrefix+path]
			ownPlaced := ownArg == path && l.placedCopyDestination(path)
			if fact != "0" && (fact != "c" || !ownPlaced && (i > 0 || ownCopy == "" || ownCopy != path)) {
				return true
			}
			forms = []string{filepath.Clean(name)}
		}
		for _, scope := range l.opaqueScopes {
			if scope.childrenOnly && filepath.Clean(path) == scope.path &&
				complete && len(forms) > 0 && forms[len(forms)-1] == scope.path {
				continue
			}
			if scope.copy && scope.path == ownCopy {
				continue
			}
			if i > 0 && scope.copy && scope.path == name && ownArg == path && l.copyDestinationCount(name) == 1 {
				// The start-directory spelling of a copy's own destination
				// that a directory change placed elsewhere (cd p && cp -a d
				// d-bak) is that copy's own write (rel-1-0-6:GAP-0292).
				continue
			}
			for _, form := range forms {
				if form == scope.path || strings.HasPrefix(form, scope.path+string(filepath.Separator)) {
					return true
				}
			}
		}
	}
	return false
}

// writePathForms includes every traversed name and link hop. An extractor
// may replace a link inside its scope after this check, so the intermediate
// forms matter even when the final target is outside that scope.
const maxOpaquePathForms = 256

func writePathForms(path string, linkDepth int) ([]string, bool) {
	_, forms, _, ok := walkWritePath("", path, linkDepth, true, false)
	return forms, ok
}

// directoryStackOperand stands for a bash directory-stack tilde word (~1,
// ~+2, ~-1, ~+, ~- alone or before a slash) in the copy and archive argv the
// link walk reads. The shell expands such a word to one directory path
// (or leaves it literal): never to an option or to several words. A source
// spelled so is a path the walk does not place, read as a possible link; a
// destination spelled so keeps the dynamic reading (GAP-2552).
const directoryStackOperand = "\x00directory-stack:"

var directoryStackTilde = lazyregexp.New(`^~([+-]?[0-9]{1,3}|[+-])(/|$)`)

// withDirectoryStackOperands returns words and static with each all-literal
// directory-stack tilde word read as a static directoryStackOperand path,
// unless destination (the call destination of that reading) is one. A word
// that places (directoryStackPlaces) expands the same way wherever the call
// may run is read as that directory instead, so the walk inspects it like
// any other source (GAP-2586); expanded lists those directory paths. The
// shell expands such a word to a local directory: on a native Windows host
// the walk spells it as a drive path (C:\...), which is never an rsync
// remote source (Git Bash spells it /c/...).
func withDirectoryStackOperands(args []*syntax.Word, words []string, static []bool, places []stackPlace, destination func([]string, []bool) string) ([]string, []bool, []string) {
	var stackWords []string
	var stackStatic []bool
	var stackArgs []int
	for i, arg := range args {
		if i == 0 || static[i] || len(arg.Parts) != 1 {
			continue
		}
		lit, ok := arg.Parts[0].(*syntax.Lit)
		if !ok || !directoryStackTilde.MatchString(lit.Value) || strings.ContainsAny(lit.Value, "*?[") {
			continue
		}
		if stackWords == nil {
			stackWords, stackStatic = slices.Clone(words), slices.Clone(static)
		}
		stackWords[i], stackStatic[i] = directoryStackOperand+lit.Value, true
		stackArgs = append(stackArgs, i)
	}
	if stackWords == nil || strings.Contains(destination(stackWords, stackStatic), directoryStackOperand) {
		return words, static, nil
	}
	var expanded []string
	for _, i := range stackArgs {
		if path, ok := expandDirectoryStackWord(strings.TrimPrefix(stackWords[i], directoryStackOperand), places); ok {
			stackWords[i] = path
			expanded = append(expanded, path)
		}
	}
	return stackWords, stackStatic, expanded
}

// straightLineReadings are the readings of a command that the default and
// permissive tiers of the gateway judge (Input.LoopBindsStraightLine), for a
// command whose functions or IFS can make them differ from the whole-script
// reading above: that reading counts any declaration or IFS in the script,
// the gateway tier follows what each call of a function meets. The syntax
// tree decides (actionfacts.StraightLineReadingDiffers), not the spelling of
// the text. A gateway behind ProtectHome reads the links of both from the map.
func straightLineReadings(input actionfacts.Input, command string) []actionfacts.SimpleCommand {
	if file, parsed := parseShell(command); !parsed || !actionfacts.StraightLineReadingDiffers(file) {
		return nil
	}
	input.LoopBindsStraightLine = true
	return actionfacts.SimpleCommands(input, actionfacts.Analyze(input).AtHookFolder())
}

// readingReachesLink reports a reading with a write operand that lies behind a
// link, the only reading whose map needs more than its text has: a reading
// that names no link has the answer of the command text.
func readingReachesLink(reading, cwd, home string) bool {
	operands, _, _ := ShellWriteOperands(reading, cwd, home)
	operands = append(operands, LiteralWriteOperands(reading, cwd, home)...)
	for _, edit := range inPlaceStateOperands(reading, cwd, home, KnownUser{}) {
		operands = append(operands, edit.path)
	}
	for _, operand := range operands {
		path := OperandPath(operand, cwd)
		if resolved, ok := ResolveWriteTarget(path); !ok || resolved != filepath.Clean(path) {
			return true
		}
	}
	return false
}

// maxResolvedReadings is the most readings of a command, with a variable
// resolved to the value the walk follows, that the map describes; past it the
// map says it is incomplete.
const maxResolvedReadings = 64

func commandLinksWithFacts(command, cwd, home string, facts map[string]string, record bool) shellLinks {
	return commandLinks(command, cwd, home, facts, record, false)
}

// guestCommandLinksWithFacts places a Linux guest's link calls in its logical
// directories even when this host resolves a directory such as /tmp through a
// different physical spelling.
func guestCommandLinksWithFacts(command, cwd, home string, facts map[string]string) shellLinks {
	return commandLinksForGuest(command, cwd, home, facts, false, false, true)
}

// commandLinks reads the links of command. A nested literal shell body
// returns its facts without the end checks: its caller runs them once
// over its own links and the body links together.
func commandLinks(command, cwd, home string, facts map[string]string, record, nested bool) shellLinks {
	return commandLinksForGuest(command, cwd, home, facts, record, nested, false)
}

func commandLinksForGuest(command, cwd, home string, facts map[string]string, record, nested, guest bool) shellLinks {
	links, fallback := commandLinksReadForGuest(command, cwd, home, facts, record, nested, true, guest)
	if fallback {
		// A copy of links on disk that the end of the command does not let
		// us read is read as before, an opaque copy scope at the copy call
		// (rel-1-0-6:GAP-0274).
		links, _ = commandLinksReadForGuest(command, cwd, home, facts, record, nested, false, guest)
	}
	return links
}

// commandLinksRead is commandLinks; readDisk reads the link-keeping copies
// of links on disk as those links (copyDiskLinks). fallback reports such a
// copy that could not be read so.
func commandLinksRead(command, cwd, home string, facts map[string]string, record, nested, readDisk bool) (shellLinks, bool) {
	return commandLinksReadForGuest(command, cwd, home, facts, record, nested, readDisk, false)
}

func commandLinksReadForGuest(command, cwd, home string, facts map[string]string, record, nested, readDisk, guest bool) (shellLinks, bool) {
	links := shellLinks{known: true, callAt: -1, scopeAt: -1}
	file, parsed := parseShell(command)
	if !parsed {
		// Resolve already marks a command that does not parse incomplete.
		// PowerShell text rarely parses as shell; its New-Item links are read
		// however their parameters are spelled (rel-1-0-10:GAP-0849: only the
		// -ItemType spelling opaqueLink finds was read here).
		if opaqueLink.MatchString(command) || commandNewItemLinkSpelled(command) {
			if twin, ok := powerShellLinkTwin(command, cwd, home); ok {
				return commandLinksReadForGuest(twin, cwd, home, facts, record, nested, readDisk, guest)
			}
			links.unknown(true)
		}
		return links, false
	}
	if opaqueLinkText(file, maskCmdMklinkCalls(file, command, home), home) || newItemLinkText(file, command, home) {
		// A PowerShell New-Item link and Move-Item with static operands are
		// read as the ln and mv they are (rel-1-0-10:GAP-0749); every other
		// link-making text keeps the opaque reading.
		if twin, ok := powerShellLinkTwin(command, cwd, home); ok {
			return commandLinksReadForGuest(twin, cwd, home, facts, record, nested, readDisk, guest)
		}
		if !links.addPythonLiteralLinks(file, command, cwd, home) {
			links.unknown(true)
			return links, false
		}
	}
	linkCall, linkCWD := staticChangedDirectoryLink(file, cwd, home)
	linkDirs, nestedCopyDirs, linkDirsKnown := topLevelLinkDirectories(file, cwd, home)
	if guest && linkCall != nil {
		// The special three-statement reader checks cd on this host and
		// returns its physical directory. Only the guest link proof must
		// place the link where the Linux guest names that directory.
		if dirs := linkDirs[linkCall]; len(dirs) == 1 {
			linkCWD = dirs[0]
		}
	}
	knownWords, knownValues := knownWordParameters(command, file, home, cdEnterable(cwd, facts, record), linkDirs)
	loopWords := boundedLoopIteratorWords(command, file, home)
	lineWords := straightLineWords(command, file, home)
	var boundedLoopCopies map[*syntax.CallExpr][]string
	if strings.Contains(command, "for") && strings.Contains(command, "cp") {
		boundedLoopCopies = boundedLoopCopyCalls(file, cwd, home)
	}
	var boundedGlobLoopCopies map[*syntax.CallExpr][]string
	if strings.Contains(command, "for") && strings.Contains(command, "*.txt") && strings.Contains(command, "cp") {
		boundedGlobLoopCopies = boundedGlobLoopCopyCalls(file, cwd, home, facts, record)
	}
	stackPlaces := directoryStackPlaces(file, command, cwd, home)
	env := expand.ListEnviron("HOME=" + strings.TrimRight(home, "/"))
	renames, cds, wrappedCds := false, false, false
	// orderedBodyCdsEnd: the end of the last literal shell body whose own
	// directory change is the only one it makes and that runs once, in
	// order, with no link or scope of its own; otherCds: any other
	// directory change (rel-1-0-10:GAP-0839).
	orderedBodyCdsEnd, otherCds := -1, false
	// unplacedMoves, unplacedLinks: a followed move or a link call that the
	// top-level statement walk did not place in its directories.
	unplacedMoves, unplacedLinks := false, false
	// unplacedScopes: a scope read in the starting directory, not where the
	// statement walk placed its call.
	unplacedScopes := false
	var copyScopes []string
	// linkCopies: link-keeping copies that copyLinks may read as copies of
	// the command's own links instead of opaque copy scopes.
	var linkCopies []linkCopy
	// diskCopies: link-keeping copies of sources with links on disk whose
	// texts are known (copyDiskLinks).
	var diskCopies []linkCopy
	// treeCopies: recursive and link-keeping copies, read at the end
	// against the opaque scopes (copyScopedTrees).
	var treeCopies []treeCopy
	var renameOps []renameOp
	var findMoves []findMove
	// placedLinkNames: the names of plain link calls the statement walk
	// placed in the starting directory (GAP-0091).
	var placedLinkNames []string
	placedLinkCalls := make(map[*syntax.CallExpr]bool)
	boundPrograms := actionBoundProgramWords(file, home)
	// A literal shell -c body is read in this directory only when nothing in
	// the command changes directory first.
	changesDirectory := ChangesDirectory(command)
	sequential := sequentialListCalls(file)
	pipedCalls := pipedInputCalls(file)
	syntax.Walk(file, func(node syntax.Node) bool {
		call, isCall := node.(*syntax.CallExpr)
		if !isCall || len(call.Args) == 0 {
			return true
		}
		links.callAt = int(call.Pos().Offset())
		links.scopeAt = links.callAt
		copyEnd := -1
		if sequential[call] {
			copyEnd = int(call.End().Offset())
		}
		args := call.Args
		words := make([]string, len(args))
		static := make([]bool, len(args))
		for i, arg := range args {
			words[i], static[i] = staticShellWord(arg, env, home != "")
		}
		if !static[0] {
			words[0], static[0] = staticProgramWord(args[0], home)
		}
		if !static[0] {
			words[0], static[0] = boundPrograms[call]
			static[0] = words[0] != ""
		}
		program, start := "", call.Pos()
		if static[0] {
			program = programBase(words[0])
		}
		// A static prefix wrapper (nohup, nice, env NAME=value, sudo -u)
		// runs its child argv in this directory: the child is read as the
		// plain call, so nohup ln -sf a ~/.local/bin/tool is the plain ln
		// (RV-p3i3-1). A wrapper that moves the directory or changes which
		// program the child word names keeps the wrapper reading below.
		if index, wrapped := plainWrappedChild(words, static); wrapped {
			args, words, static, start = args[index:], words[index:], static[index:], args[index].Pos()
			program = programBase(words[0])
		}
		// A static wrapper that only moves the directory (env -C DIR,
		// env --chdir DIR) runs a copy, archive (GAP-2551) or link child
		// (GAP-2579) there.
		movedDir := ""
		if run, ok := actionfacts.StaticPrefixWrapperChild(words, static); ok && run.Dir != "" && !run.DirUnknown &&
			!run.ChangesResolution && run.Index < len(words) && static[run.Index] && words[run.Index] != "" &&
			(slices.Contains(copyPrograms, programBase(words[run.Index])) || slices.Contains(archivePrograms, programBase(words[run.Index])) ||
				slices.Contains(linkPrograms, programBase(words[run.Index]))) {
			movedDir = run.Dir
			args, words, static, start = args[run.Index:], words[run.Index:], static[run.Index:], args[run.Index].Pos()
			program = programBase(words[0])
		}
		// A call after a cd that may fail may run in more than one
		// directory; each is read (GAP-2574).
		callDirs := []string{cwd}
		if placed, ok := linkDirs[call]; ok {
			callDirs = placed
		} else if slices.Contains(copyPrograms, program) {
			if placed, ok := nestedCopyDirs[call]; ok {
				callDirs = placed
			}
		}
		if movedDir != "" {
			moved := make([]string, 0, len(callDirs))
			for _, dir := range callDirs {
				moved = append(moved, OperandPath(movedDir, dir))
			}
			callDirs = moved
		}
		// busybox ln and toybox ln are ln (GAP-1521).
		for slices.Contains(multicallPrograms, program) && len(args) > 1 {
			args, words, static, start = args[1:], words[1:], static[1:], args[1].Pos()
			program = ""
			if static[0] {
				program = programBase(words[0])
			}
		}
		// A copy operand spelled as a brace expansion of plain text is the
		// fixed words bash makes of it, read like any other operand: a
		// non-static word would open an unbounded copy scope that makes
		// every write of the call opaque (rel-1-0-6 GAP-0202).
		if slices.Contains(copyPrograms, program) || slices.Contains(archivePrograms, program) {
			// A copy operand named by a parameter with one known plain
			// value is that fixed word (rel-1-0-6:GAP-0235).
			for i := 1; i < len(args); i++ {
				if value, known := knownValues[args[i]]; known && !static[i] {
					words[i], static[i] = value, true
				}
			}
			if slices.Contains(copyPrograms, program) {
				// A copy word spelled with a name a top-level assignment
				// fixed is that word (straightLineWords, rel-1-0-10:GAP-0839).
				for i := 1; i < len(args); i++ {
					if value, known := lineWords[args[i]]; known && !static[i] {
						words[i], static[i] = value, true
					}
				}
				words, static = links.loopCopyWords(args, words, static, loopWords, callDirs)
				args, words, static = spliceCopyBraceWords(args, words, static, copyBraceWordFields(args, static, env))
			}
		}
		// A directory-stack tilde (~1, ~-) in a copy or archive argv is one
		// path, never an option (GAP-2552). A copy that makes links (cp -s,
		// cp -l) keeps the dynamic reading: the walk would record the
		// placeholder as the link target.
		// stackSources: the directory-stack words of the call read as the
		// directory the stack holds.
		var stackSources []string
		switch {
		case slices.Contains(copyPrograms, program):
			if makesLinks, _ := copyLinkOptions(args[1:], words[1:], static[1:]); !makesLinks {
				words, static, _ = withDirectoryStackOperands(args, words, static, stackPlaces[call], func(words []string, static []bool) string {
					return cpDestination(words[1:], static[1:], cwd)
				})
			}
		case slices.Contains(archivePrograms, program):
			words, static, stackSources = withDirectoryStackOperands(args, words, static, stackPlaces[call], func(words []string, static []bool) string {
				return archiveDestination(program, words[1:], static[1:], cwd)
			})
			if slices.Contains(static, false) {
				// A PowerShell call of a Windows home names its folder in
				// PowerShell words: read the call with those (GAP-1634).
				if psWords, psStatic, ok := psArchiveCallWords(command[call.Pos().Offset():call.End().Offset()], program, home); ok {
					words, static = psWords, psStatic
				}
			}
		}
		if opaqueProgram(program) {
			if program == "new-item" && !powerShellNewItemMayMakeLink(words[1:], static[1:], pipedCalls[call]) {
				// A file or a folder: New-Item makes no link (GAP-0801).
				return true
			}
			links.unknown(true)
			return true
		}
		mklink, isMklink := cmdMklinkArgs(words, static)
		switch {
		case program == "":
			// A program named by a parameter or a substitution may be ln.
			links.unknown(false)
		case isMklink:
			// cmd /c "mklink [/H|/D|/J] LINK TARGET" makes the link ln makes
			// (GAP-2229).
			workingDirectories := []string{cwd}
			if placed, ok := linkDirs[call]; ok {
				workingDirectories = placed
			} else {
				unplacedLinks = true
			}
			links.linkTexts = append(links.linkTexts, command[call.Pos().Offset():call.End().Offset()])
			for _, workingDirectory := range workingDirectories {
				placed, read := cmdMklinkDriveRelative(words, mklink, workingDirectory)
				if !read || !links.add("ln", placed, workingDirectory) {
					links.unknown(true)
				}
			}
		case slices.Contains(linkPrograms, program):
			workingDirectories := []string{cwd}
			if placed, ok := linkDirs[call]; ok {
				workingDirectories = placed
			}
			if call == linkCall {
				workingDirectories = []string{linkCWD}
			}
			if movedDir != "" || nested && changesDirectory {
				workingDirectories = callDirs
				// An operand that names SSH or DefenseClaw state read from the
				// moved directory, or from the directory a shell body changes
				// to first, keeps the wrapper reading (RV-p1c A09).
				state := newStateReach(home)
				for i, word := range words[1:] {
					if !static[i+1] || strings.HasPrefix(word, "-") {
						continue
					}
					for _, dir := range callDirs {
						if state.hits(filepath.Clean(OperandPath(word, dir))) {
							links.unknown(true)
						}
					}
				}
			}
			if _, placed := linkDirs[call]; !placed && call != linkCall {
				unplacedLinks = true
			}
			links.linkTexts = append(links.linkTexts, command[call.Pos().Offset():call.End().Offset()])
			if slices.Contains(static, false) {
				links.unknown(true)
				break
			}
			before := len(links.aliases)
			for _, workingDirectory := range workingDirectories {
				if !links.add(program, words[1:], workingDirectory) {
					links.unknown(true)
				}
			}
			if _, placed := linkDirs[call]; placed && !nested && movedDir == "" && call != linkCall &&
				len(workingDirectories) == 1 && workingDirectories[0] == cwd {
				for _, alias := range links.aliases[before:] {
					placedLinkNames = append(placedLinkNames, alias.name)
				}
				placedLinkCalls[call] = true
			}
		case slices.Contains(copyPrograms, program):
			_, topLevelPlaced := linkDirs[call]
			_, nestedPlaced := nestedCopyDirs[call]
			var globDestinations []string
			// The copy alone, or after static top-level cd statements
			// (rel-1-0-10:GAP-2429), lists every destination it may write.
			globCall, _ := copySourceGlobCall(file, cwd, home)
			globSafe := globCall == call && len(callDirs) > 0
			for _, dir := range callDirs {
				paths, safe := copySourceGlobDestinations(call, dir, cwd, home, facts, record)
				if !safe {
					globSafe = false
					break
				}
				globDestinations = append(globDestinations, paths...)
			}
			if globSafe {
				links.copyDestinations = append(links.copyDestinations, globDestinations...)
				for _, destination := range globDestinations {
					links.noteCopyEnd(destination, copyEnd)
				}
				if topLevelPlaced || nestedPlaced {
					links.placedCopyDestinations = append(links.placedCopyDestinations, globDestinations...)
				}
				return true
			}
			if destinations := boundedLoopCopies[call]; len(destinations) != 0 {
				links.copyDestinations = append(links.copyDestinations, destinations...)
				for _, destination := range destinations {
					links.noteCopyEnd(destination, copyEnd)
				}
				return true
			}
			if destinations := boundedGlobLoopCopies[call]; len(destinations) != 0 {
				links.copyDestinations = append(links.copyDestinations, destinations...)
				for _, destination := range destinations {
					links.noteCopyEnd(destination, copyEnd)
				}
				if topLevelPlaced || nestedPlaced {
					links.placedCopyDestinations = append(links.placedCopyDestinations, destinations...)
				}
				return true
			}
			if !topLevelPlaced && !nestedPlaced {
				unplacedScopes = true
			}
			firstDestination := len(links.copyDestinations)
			// A copy after static top-level cd statements runs in the
			// directory they name: its sources are read there, not in the
			// starting directory, where a missing source read as a possible
			// link and made cd ~ && cp -r project project-bak a key write
			// (GAP-2551).
			for _, dir := range callDirs {
				if len(args) == 3 && !static[1] && static[2] &&
					(quotedDynamicCopySource(args[1]) || knownWords[args[1]]) && words[2] != "" && !strings.HasPrefix(words[2], "-") {
					// A quoted source is one argv word. If it expands to an option,
					// cp has no source and cannot write its fixed destination. An
					// unquoted parameter with one known plain value is one such
					// word too (knownWordParameterUses, rel-1-0-2:GAP-0004).
					links.copyDestinations = append(links.copyDestinations, OperandPath(words[2], dir))
					links.noteCopyEnd(OperandPath(words[2], dir), copyEnd)
					continue
				}
				destination := cpDestination(words[1:], static[1:], dir)
				if destination != "" {
					links.copyDestinations = append(links.copyDestinations, destination)
					links.noteCopyEnd(destination, copyEnd)
				}
				option, dynamic := copyLinkOptions(args[1:], words[1:], static[1:])
				if copyPreservesLinks(words[1:], static[1:]) {
					treeCopies = append(treeCopies, cpTreeCopy(words[1:], static[1:], dir, destination))
					diskLink := cpDiskSymlink(words[1:], static[1:], dir, home, facts, record)
					copied, readable := linkOnlyCopyOperands(words[1:], static[1:], dir)
					readable = readable && !option && !dynamic && !nested && movedDir == "" && len(callDirs) == 1
					diskRead := false
					if diskLink {
						// A copy of links already on disk whose texts the
						// hook client read is read at the end as the same
						// links at the copy's names (rel-1-0-6:GAP-0274).
						if diskRead = readDisk && readable && copied.readDiskLinks(facts, record); diskRead {
							diskCopies = append(diskCopies, copied)
						} else {
							links.unknownCopyIn(destination)
						}
					}
					// A copy that keeps links and copies only links this
					// command makes is read at the end, against every link
					// the command makes (rel-1-0-6:GAP-0259).
					if readable && !diskLink {
						linkCopies = append(linkCopies, copied)
					} else if !diskRead {
						copyScopes = append(copyScopes, destination)
					}
				}
				switch {
				case option:
					links.linkTexts = append(links.linkTexts, command[call.Pos().Offset():call.End().Offset()])
					if slices.Contains(static, false) || !links.add(program, words[1:], dir) {
						links.unknown(true)
					}
				case dynamic:
					// A word that is not static may expand to a link option.
					links.unknown(false)
					copyScopes = append(copyScopes, cpDestination(words[1:], static[1:], dir))
				}
			}
			if topLevelPlaced || nestedPlaced {
				links.placedCopyDestinations = append(links.placedCopyDestinations, links.copyDestinations[firstDestination:]...)
			}
		case slices.Contains(archivePrograms, program):
			if _, placed := linkDirs[call]; !placed {
				unplacedScopes = true
			}
			for _, dir := range callDirs { // As for a copy (GAP-2551).
				if archiveRuntimeOption(args[1:], static[1:]) {
					// An option supplied at runtime may select extraction.
					links.unknownIn(archiveDestination(program, words[1:], static[1:], dir))
				}
				if archiveMayLink(program, words[1:], static[1:]) &&
					!archiveExtractionHoldsNoLink(file, call, program, words[1:], static[1:], dir, command, home, facts, record) {
					links.unknownIn(archiveDestination(program, words[1:], static[1:], dir))
				}
				if archiveCopiesLinks(program, words[1:], static[1:]) {
					destination := archiveDestination(program, words[1:], static[1:], dir)
					copyScopes = append(copyScopes, destination)
					treeCopies = append(treeCopies, archiveTreeCopy(words[1:], static[1:], dir, destination))
					if archiveCopiesDiskSymlink(program, words[1:], static[1:], dir, home, facts, record, stackSources) {
						if destination != "" && rsyncDirectoryDestination(program, words[1:], static[1:]) && len(links.aliases) == 0 {
							links.unknownInChildren(destination)
							links.opaqueScopes[len(links.opaqueScopes)-1].anchored = true
						} else {
							links.unknownIn(destination)
						}
					}
				}
			}
		case program == "git":
			// A materializing Git command alone does not prove that a later
			// ordinary project write reaches a protected target.
			if destination, materializes := gitMaterializationScope(words[1:], static[1:], cwd); materializes &&
				destination != "" && protectedReachPath(destination, newProtectedFiles(home), filepath.Join(home, ".ssh")) {
				links.unknownIn(destination)
				unplacedScopes = true
			}
		case slices.Contains(renamePrograms, program):
			// A static mv is followed; rename (a pattern) and a dynamic
			// word are not read (GAP-2532).
			// After static top-level cd statements the mv is read in each
			// directory it may run in (GAP-2602).
			read := program != "rename" && !slices.Contains(static, false)
			var ops []renameOp
			for _, dir := range callDirs {
				op, ok := parseRename(words[1:], dir)
				if !ok {
					read = false
					break
				}
				ops = append(ops, op)
			}
			if read {
				renameOps = append(renameOps, ops...)
				if _, placed := linkDirs[call]; !placed {
					unplacedMoves = true
				}
			} else {
				renames = true
			}
		case slices.Contains(cdPrograms, program):
			cds, otherCds = true, true
		case literalShellBody(program, words, static) != "" &&
			(!changesDirectory || bodyOnlyChangesDirectory(command, call) ||
				placedShellBody(literalShellBody(program, words, static), linkDirsKnown, linkDirs, call, callDirs, movedDir)):
			// sh -c "ln -s build/out bin" makes the link the plain ln makes,
			// in the same directory: read the body as that command, so its
			// links are known (or opaque) exactly as they would be written
			// plain (GAP-2526).
			// Renames and link-copying archives in the body also act on
			// links made outside it (a top-level link renamed by sh -c
			// "mv c d"), so they count as facts of this command too.
			body, bodyDir, placedBody := literalShellBody(program, words, static), cwd, false
			if changesDirectory && !bodyOnlyChangesDirectory(command, call) {
				// After static top-level cd statements a body with no
				// directory change of its own runs where the statement walk
				// placed its call (rel-1-0-6:GAP-0260).
				bodyDir, placedBody = callDirs[0], true
			}
			inner := commandLinksForGuest(body, bodyDir, home, facts, record, true, guest)
			links.merge(inner)
			renames = renames || inner.renames
			cds = cds || inner.cds
			// A directory change that only this body makes is read by the
			// body own statement walk; the disk checks of a nested directory
			// change still guard the links made outside it (GAP-2533).
			wrappedCds = wrappedCds || inner.wrappedCds || changesDirectory && !placedBody
			if inner.cds || inner.wrappedCds || changesDirectory && !placedBody {
				// Such a body changes only its own directory. Run once and
				// in order, in the foreground, with no link or scope of its
				// own, it has ended before any scope a later call opens
				// (rel-1-0-10:GAP-0839).
				if sequential[call] && !inner.wrappedCds && !inner.opaque && !inner.unread && len(inner.aliases) == 0 &&
					shellBodyRunsInForeground(body) {
					orderedBodyCdsEnd = max(orderedBodyCdsEnd, int(call.End().Offset()))
				} else {
					otherCds = true
				}
			}
			copyScopes = append(copyScopes, inner.copyScopes...)
			renameOps = append(renameOps, inner.renameOps...)
			findMoves = append(findMoves, inner.findMoves...)
		default:
			// A wrapper (sudo, env, xargs, find -exec, sh -c) may run one.
			text := command[start.Offset():call.End().Offset()]
			switch {
			case tactics.RunsProgram(text, linkPrograms...):
				links.unknown(true)
			case tactics.RunsProgram(text, copyPrograms...) && copyLinkOption.MatchString(text):
				// The option may be the wrapper's own, as in bash -lc.
				mayLink, copyWord := wrappedMayLink(text)
				links.unknown(mayLink || !copyWord)
			case tactics.RunsProgram(text, multicallPrograms...) || tactics.RunsProgram(text, archivePrograms...):
				if mayLink, _ := wrappedMayLink(text); mayLink {
					links.unknown(true)
				}
			}
			renames = renames || tactics.RunsProgram(text, renamePrograms...)
			// env -C DIR, sudo -D DIR and find -execdir run their child in
			// another directory, like a cd in a nested shell (GAP-2533).
			if tactics.RunsProgram(text, cdPrograms...) || wrapperChangesDirectory(program, words, static) {
				cds, wrappedCds, otherCds = true, true, true
			}
			// find -exec runs its child argv, which the wrapper reading
			// above does not see (GAP-2533). A find -exec mv into a fixed
			// project directory is read as a move.
			var moves []findMove
			moveRead := true
			for _, dir := range callDirs {
				move, ok := parseFindMove(program, words, static, dir)
				if !ok {
					moveRead = false
					break
				}
				moves = append(moves, move)
			}
			for _, child := range findExecCommands(command, program, args, words, static) {
				if tactics.RunsProgram(child, linkPrograms...) {
					links.unknown(true)
				}
				if tactics.RunsProgram(child, renamePrograms...) {
					if moveRead {
						findMoves = append(findMoves, moves...)
						if _, placed := linkDirs[call]; !placed {
							unplacedMoves = true
						}
					} else {
						renames = true
					}
				}
				if tactics.RunsProgram(child, cdPrograms...) {
					cds, wrappedCds, otherCds = true, true, true
				}
			}
		}
		return true
	})
	links.scopeAt = -1
	links.copyScopedTrees(treeCopies)
	if nested {
		links.renames, links.cds, links.copyScopes = renames, cds, copyScopes
		links.renameOps, links.wrappedCds, links.findMoves = renameOps, wrappedCds, findMoves
		return links, false
	}
	links.callAt = -1
	if len(diskCopies) > 0 {
		// The copy of a link on disk is that link at the copy's name, read
		// only in a command that moves no link and no directory and whose
		// link operations were all read (rel-1-0-6:GAP-0274).
		read := links.known && !links.opaque && !renames && !cds && !wrappedCds && len(renameOps) == 0 && len(findMoves) == 0
		for _, copied := range diskCopies {
			if !read || !links.copyDiskLinks(copied) {
				return links, true
			}
		}
	}
	if len(links.aliases) > 0 {
		// cp -a of a link the command makes copies the link itself: the copy
		// stores the same target text, read from its own directory. It is
		// read so only in a command that moves no link and no directory and
		// whose link operations were all read (rel-1-0-6:GAP-0259).
		read := links.known && !links.opaque && !renames && !cds && !wrappedCds && len(renameOps) == 0 && len(findMoves) == 0
		for _, copied := range linkCopies {
			if !read || !links.copyLinks(copied, facts) {
				copyScopes = append(copyScopes, copied.destination)
			}
		}
		for _, scope := range copyScopes {
			links.unknownCopyIn(scope)
		}
	} else {
		for _, copied := range linkCopies {
			copyScopes = append(copyScopes, copied.destination)
		}
	}
	if len(links.aliases) > 0 {
		// A rename keeps the links known only when every rename is a
		// static mv read in the starting directory and every link is an
		// ordinary project link (GAP-2532). A directory change that only a
		// nested shell or a wrapper runs is not placed by the statement
		// walk, so a link that may reach SSH or DefenseClaw state is opaque
		// after it (GAP-2533); a link to a system tool or a sibling
		// directory stays known, as with a plain cd.
		//
		// The disk walks (aliasesAwayFromState, findMovesClear,
		// linkedTreesClear) read the user home. Behind ProtectHome the
		// gateway cannot open the command directory, so it takes their
		// answer from the user-side hook, which ran the same walks on the
		// user view of the disk (LinksStableKey, GAP-2564); for a nested
		// cd or a find -exec mv too (GAP-2600). The rename reading is
		// the gateway own; only a move source it may not read is judged
		// by that user-side reading (GAP-0091).
		stable := true
		// One work budget for every linked tree walk of this reading
		// (linkedTreeWork, rel-1-0-10:GAP-1727).
		work := &linkedTreeWork{}
		moves := len(renameOps) > 0 || len(findMoves) > 0
		walked := moves || wrappedCds
		_, readable := ResolveWriteTarget(cwd)
		userView := !readable && facts[LinksStableKey] == "1"
		switch {
		case renames || moves && cds && (!linkDirsKnown || unplacedMoves || unplacedLinks):
			// A move after a directory change is followed only where the
			// statement walk placed it and every link (GAP-2602).
			stable = false
		case moves:
			stable = links.followRenames(renameOps, userView)
		}
		// LINK/.. resolves from the link target, which no lexical reading
		// places; both gateways read it, so a LinksStableKey cannot hide it.
		if stable && !links.dotDotPastLinksClear(command, cwd, home) {
			stable = false
		}
		walkFailed := false
		if stable && walked && !userView {
			stable = links.findMovesClear(findMoves, home) && links.aliasesAwayFromState(cwd, home)
			// A nested cd or a find -exec mv may also go below a linked
			// directory through a disk link to state (RV-c4-1).
			if stable && (wrappedCds || len(findMoves) > 0) {
				stable = links.linkedTreesClear(command, cwd, home, wrappedCds, findMoves, work)
			}
			// A move after a directory change is followed as a plain one
			// only when no entry it takes is a disk link to state (GAP-2602).
			if stable && cds {
				stable = movedEntriesAwayFromState(renameOps, findMoves, home, work)
			}
			links.movesStable = stable
			walkFailed = !stable
		}
		unplacedRelative := cds && links.relative && linkCall == nil && !linkDirsKnown
		// Links and moves of plain names only (sameFolderNameLinks) reach
		// what those names reach written directly, wherever an unplaced cd
		// leaves them: they are read as the walk places the direct names
		// (rel-1-0-10:GAP-0571).
		if (!stable && !walkFailed || unplacedRelative) && cds && !renames && !wrappedCds && len(findMoves) == 0 &&
			links.known && !links.opaque && !links.unread && links.sameFolderNameLinks(renameOps, file, home) {
			stable, unplacedRelative = links.followRenames(renameOps, userView), false
			if stable && !userView {
				stable = links.dotDotPastLinksClear(command, cwd, home) && links.aliasesAwayFromState(cwd, home) &&
					movedEntriesAwayFromState(renameOps, findMoves, home, work)
				links.movesStable = stable
			}
		}
		if !stable || unplacedRelative {
			// Only the disk walks of a nested directory change failed, with no
			// move and no other unread link: the names of the link calls
			// that the command enters with cd alone stay judged where they
			// are written (GAP-0091).
			nameOnly := walkFailed && !unplacedRelative && !renames && !moves && !links.opaque && !links.unread && links.known
			links.unknown(true)
			if nameOnly {
				links.linkNameOnly = enteredOnlyLinkNames(file, command, cwd, home, placedLinkNames, links.aliases, links.linkTexts, placedLinkCalls)
			}
		}
	}
	// Scopes are read against the starting directory; after a directory
	// change a relative write may land in a scope under another name. Where
	// the statement walk placed every scope, the own destination of a placed
	// copy is still read against its own scope (GAP-2579).
	if cds && len(links.opaqueScopes) > 0 && (otherCds || !links.scopesAfter(orderedBodyCdsEnd)) {
		_, statementDirs, statementsKnown := topLevelStatementDirectories(file, cwd, home)
		if linkDirsKnown && !wrappedCds && !unplacedScopes {
			links.cdScopes = true
			if statementsKnown {
				links.cdFrom = cwd
				links.cdDirs = []string{cwd}
				for _, dir := range statementDirs {
					if !slices.Contains(links.cdDirs, dir) {
						links.cdDirs = append(links.cdDirs, dir)
					}
				}
			}
		} else {
			anchored := !links.globalOpaque && !links.globalOther && !links.unread
			for _, scope := range links.opaqueScopes {
				anchored = anchored && scope.anchored
			}
			links.cdOnlyGlobal = anchored
			links.globalOpaque, links.globalOther = true, true
		}
	}
	// Scopes are read against the directories the shell is seen to stand
	// in. Shell code this package does not read may change the directory
	// with no visible cd (. ./x.sh; trap "cd unpack" DEBUG; an alias of cd),
	// so a relative write may land in a scope under another name; with or
	// without a cd, every write is then opaque (rel-1-0-6:GAP-0260 review).
	if len(links.opaqueScopes) > 0 && hiddenDirectoryChange(file, home, 0) {
		links.cdOnlyGlobal = false
		links.globalOpaque, links.globalOther = true, true
	}
	// A plain cd whose archive and move statements were both placed keeps
	// the scoped-move proof: the move's absolute source and destination do
	// not change meaning with that cd (GAP-0392).
	links.readScopedMoves(renameOps, command, cwd, home, wrappedCds || cds && !links.cdScopes)
	links.renames, links.cds, links.copyScopes = renames, cds, copyScopes
	links.renameOps, links.wrappedCds, links.findMoves = renameOps, wrappedCds, findMoves
	return links, false
}

// hiddenDirectoryPrograms run shell code this package does not read, or
// change how a later word runs, so the shell may change its directory with
// no cd statement to see: a sourced file, a trap, an alias (with shopt -s
// expand_aliases), exec, and builtin or command in front of cd.
var hiddenDirectoryPrograms = []string{".", "source", "trap", "alias", "shopt", "exec", "builtin", "command"}

// maxHiddenDirectoryDepth bounds the literal eval and sh -c bodies that
// hiddenDirectoryChange reads; a deeper body counts as a hidden change.
const maxHiddenDirectoryDepth = 4

// hiddenDirectoryChange reports a command that may change the shell's
// directory where no static cd shows it: a hiddenDirectoryPrograms call, a
// call of a function the command defines, an eval whose argument is not
// literal, or such a call in a literal eval or sh -c body.
func hiddenDirectoryChange(file *syntax.File, home string, depth int) bool {
	if depth > maxHiddenDirectoryDepth {
		return true
	}
	functions := definedFunctionNames(file)
	hidden := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && !hidden {
			hidden = callHidesDirectoryChange(call, functions, home, depth)
		}
		return !hidden
	})
	return hidden
}

// definedFunctionNames is the names of the functions file defines.
func definedFunctionNames(file *syntax.File) map[string]bool {
	functions := make(map[string]bool)
	syntax.Walk(file, func(node syntax.Node) bool {
		if decl, ok := node.(*syntax.FuncDecl); ok && decl.Name != nil {
			functions[decl.Name.Value] = true
		}
		return true
	})
	return functions
}

// callHidesDirectoryChange reports one call of the kind hiddenDirectoryChange
// counts.
func callHidesDirectoryChange(call *syntax.CallExpr, functions map[string]bool, home string, depth int) bool {
	if len(call.Args) == 0 {
		return false
	}
	words := make([]string, len(call.Args))
	static := make([]bool, len(call.Args))
	for i, arg := range call.Args {
		words[i], static[i] = StaticWord(arg, home)
	}
	if !static[0] {
		// A dynamic program word is read elsewhere (known is false).
		return false
	}
	body := func(text string) bool {
		inner, parsed := parseShell(text)
		return !parsed || hiddenDirectoryChange(inner, home, depth+1)
	}
	program := programBase(words[0])
	switch {
	case slices.Contains(hiddenDirectoryPrograms, program) || functions[words[0]]:
		return true
	case program == "eval":
		if slices.Contains(static[1:], false) {
			return true
		}
		return body(strings.Join(words[1:], " "))
	default:
		if text := literalShellBody(program, words, static); text != "" {
			return body(text)
		}
	}
	return false
}

// hiddenDirectoryChangeBefore reports a call that hiddenDirectoryChange
// counts and that ends before offset: only the calls after it can stand in a
// directory it changed.
func hiddenDirectoryChangeBefore(file *syntax.File, home string, offset uint) bool {
	functions := definedFunctionNames(file)
	hidden := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && !hidden && call.End().Offset() <= offset {
			hidden = callHidesDirectoryChange(call, functions, home, 0)
		}
		return !hidden
	})
	return hidden
}

// topLevelLinkDirectories places the link, copy and archive calls of a
// command whose directory changes are all static top-level cd statements in
// a ; / && / || list (cd build && ln ../a.txt b1, cd ~ && cp -r a b): each
// call runs in the directory the cd statements before it name, read
// lexically from cwd (GAP-1742, GAP-2551); a call after a cd that may fail
// runs in each directory it may stand in (GAP-2574). A plain ( ... )
// subshell is read the same way, and its cd statements end with it. known is false when any
// cd, pushd or popd is elsewhere or dynamic, so the link scope keeps its
// conservative reading. A nested copy inherits the directory of its
// enclosing placed statement when the walk sees no nested directory change.
func topLevelLinkDirectories(file *syntax.File, cwd, home string) (dirs, nestedCopies map[*syntax.CallExpr][]string, known bool) {
	statements, placed, known := topLevelStatementDirectories(file, cwd, home)
	if !known {
		return nil, nil, false
	}
	dirs = make(map[*syntax.CallExpr][]string)
	for i, stmt := range statements {
		// Every call starts in its directories; a wrapper that moves the
		// directory (env -C) moves it from there.
		var topCall *syntax.CallExpr
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			dirs[call] = append(dirs[call], placed[i])
			topCall = call
		}
		// A nested copy in a loop, conditional, group, pipeline, time
		// clause or top-level call argument runs in this statement's
		// directory. The call itself is already placed above.
		syntax.Walk(stmt, func(node syntax.Node) bool {
			call, ok := node.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if call == topCall {
				return true
			}
			program, static := StaticWord(call.Args[0], home)
			if static && slices.Contains(copyPrograms, programBase(program)) {
				if nestedCopies == nil {
					nestedCopies = make(map[*syntax.CallExpr][]string)
				}
				if !slices.Contains(nestedCopies[call], placed[i]) {
					nestedCopies[call] = append(nestedCopies[call], placed[i])
				}
			}
			return true
		})
	}
	return dirs, nestedCopies, true
}

// topLevelStatementDirectories lists the top-level statements of a ; / && /
// || list other than its cd statements, each with every directory it may run
// in, read lexically from cwd through the static cd statements before it
// (GAP-1742). A statement that may run in two directories is listed once for
// each. A cd, pushd or popd may fail (a missing or unreadable directory):
// the statements an && after it runs see only the changed directory, but a
// statement after ; or || also runs where the shell stood before, so
// pushd /missing; cp a.txt ../.defenseclaw/config.yaml is read in both
// directories (GAP-2574). The statements of a plain ( ... ) subshell are
// listed in its place, and its cd statements end with it (GAP-2551). A
// top-level pushd of one static directory that CDPATH cannot move
// (absolute, ~, . or ..) moves as cd does and keeps the directory it left
// for a bare popd (GAP-2562). known is false when any cd, pushd or popd is
// elsewhere or dynamic, a pushd or popd takes another form, a popd has no
// pushd to return to, a top-level program word is not static, or the
// command has more possible directories than are read.
func topLevelStatementDirectories(file *syntax.File, cwd, home string) (statements []*syntax.Stmt, dirs []string, known bool) {
	return topLevelStatementPlaces(file, cwd, home, false)
}

// topLevelStatementPlaces is topLevelStatementDirectories; hiddenAllowed
// leaves out the check for a hidden directory change (hiddenDirectoryChange),
// for a caller that reads only the statements before the first one
// (hiddenDirectoryChangeBefore).
func topLevelStatementPlaces(file *syntax.File, cwd, home string, hiddenAllowed bool) (statements []*syntax.Stmt, dirs []string, known bool) {
	// The calls the statement walk below places; a cd anywhere else keeps
	// the conservative reading.
	topLevel := make(map[*syntax.CallExpr]bool)
	var collect func(*syntax.Stmt)
	collect = func(stmt *syntax.Stmt) {
		plain := len(stmt.Redirs) == 0 && !stmt.Background && !stmt.Negated
		if pair, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && plain &&
			(pair.Op == syntax.AndStmt || pair.Op == syntax.OrStmt) {
			collect(pair.X)
			collect(pair.Y)
			return
		}
		if sub, ok := stmt.Cmd.(*syntax.Subshell); ok && plain {
			for _, inner := range sub.Stmts {
				collect(inner)
			}
			return
		}
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && !stmt.Background {
			topLevel[call] = true
		}
	}
	for _, stmt := range file.Stmts {
		collect(stmt)
	}
	known = true
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 || topLevel[call] {
			return true
		}
		if program, static := StaticWord(call.Args[0], home); !static || slices.Contains(cdPrograms, programBase(program)) {
			known = known && static && !slices.Contains(cdPrograms, programBase(program))
		}
		return true
	})
	if !known || !hiddenAllowed && hiddenDirectoryChange(file, home, 0) {
		return nil, nil, false
	}
	// A place is one directory the shell may stand in, with its pushd
	// stack. A subshell starts from the places it is entered in and its
	// changes end with it.
	type place struct {
		dir   string
		stack []string
	}
	// Each ; after a cd that may fail can double the places; 64 reads six
	// such cds before the conservative reading (GAP-2574 checker N04).
	const maxPlaces = 64
	join := func(sets ...[]place) []place {
		var out []place
		seen := make(map[string]bool)
		for _, set := range sets {
			for _, p := range set {
				key := p.dir + "\x00" + strings.Join(p.stack, "\x00")
				if !seen[key] {
					seen[key] = true
					out = append(out, p)
				}
			}
		}
		return out
	}
	var run func(*syntax.Stmt, []place) (succeeded, failed []place, ok bool)
	runList := func(list []*syntax.Stmt, in []place) (succeeded, failed []place, ok bool) {
		succeeded, failed = in, in
		current := in
		for _, stmt := range list {
			if succeeded, failed, ok = run(stmt, current); !ok {
				return nil, nil, false
			}
			current = join(succeeded, failed)
		}
		return succeeded, failed, true
	}
	run = func(stmt *syntax.Stmt, in []place) (succeeded, failed []place, ok bool) {
		if len(in) > maxPlaces {
			return nil, nil, false
		}
		plain := len(stmt.Redirs) == 0 && !stmt.Background && !stmt.Negated
		if pair, isPair := stmt.Cmd.(*syntax.BinaryCmd); isPair && plain &&
			(pair.Op == syntax.AndStmt || pair.Op == syntax.OrStmt) {
			leftOK, leftFailed, ok := run(pair.X, in)
			if !ok {
				return nil, nil, false
			}
			if pair.Op == syntax.AndStmt {
				rightOK, rightFailed, ok := run(pair.Y, leftOK)
				return rightOK, join(leftFailed, rightFailed), ok
			}
			rightOK, rightFailed, ok := run(pair.Y, leftFailed)
			return join(leftOK, rightOK), rightFailed, ok
		}
		if sub, isSub := stmt.Cmd.(*syntax.Subshell); isSub && plain {
			if _, _, ok := runList(sub.Stmts, in); !ok {
				return nil, nil, false
			}
			return in, in, true
		}
		call, isCall := stmt.Cmd.(*syntax.CallExpr)
		if !isCall || len(call.Args) == 0 {
			for _, p := range join(in) {
				statements, dirs = append(statements, stmt), append(dirs, p.dir)
			}
			return in, in, true
		}
		program, static := StaticWord(call.Args[0], home)
		if !static {
			return nil, nil, false
		}
		base := programBase(program)
		if !slices.Contains(cdPrograms, base) {
			placed := make(map[string]bool)
			for _, p := range in {
				if !placed[p.dir] {
					placed[p.dir] = true
					statements, dirs = append(statements, stmt), append(dirs, p.dir)
				}
			}
			return in, in, true
		}
		if len(call.Assigns) != 0 {
			return nil, nil, false
		}
		var moved []place
		for _, p := range in {
			if !filepath.IsAbs(p.dir) {
				return nil, nil, false
			}
		}
		switch base {
		case "popd":
			// A bare popd returns to the directory the last pushd left;
			// any other form, or nothing to return to, is not read. Where
			// the stack is empty the popd fails and the shell stays.
			if len(call.Args) != 1 {
				return nil, nil, false
			}
			for _, p := range in {
				if len(p.stack) > 0 {
					moved = append(moved, place{dir: p.stack[len(p.stack)-1], stack: slices.Clone(p.stack[:len(p.stack)-1])})
				}
			}
			if len(moved) == 0 {
				return nil, nil, false
			}
		default:
			target, valid := directoryChangeOperand(call, home)
			if !valid {
				return nil, nil, false
			}
			for _, p := range in {
				next := place{dir: OperandPath(target, p.dir), stack: slices.Clone(p.stack)}
				if base == "pushd" {
					next.stack = append(next.stack, p.dir)
				}
				moved = append(moved, next)
			}
		}
		moved = join(moved)
		// The change may fail; the shell then stays where it was.
		if stmt.Negated {
			return in, moved, true
		}
		return moved, in, true
	}
	if _, _, ok := runList(file.Stmts, []place{{dir: cwd}}); !ok {
		return nil, nil, false
	}
	return statements, dirs, true
}

// pushdBypassesCDPath reports a pushd operand that Bash never looks up in
// CDPATH: an absolute or home path, or one that starts with . or ..
func pushdBypassesCDPath(target string) bool {
	return filepath.IsAbs(target) || target == "~" || strings.HasPrefix(target, "~/") ||
		target == "." || target == ".." || strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../")
}

// PlacedStatement is one top-level statement of a shell command and the
// directory it runs in.
type PlacedStatement struct {
	Command string
	Dir     string
	// User is the value USER and LOGNAME have where the statement reads
	// them: the login the home spells until a statement binds one of them,
	// and empty after it (ActionKnownUser reads one statement).
	User KnownUser
}

// PlacedOrWhole is TopLevelStatements, or the whole command as one
// statement in cwd when its directories cannot be placed.
func PlacedOrWhole(command, cwd, home string) []PlacedStatement {
	if statements, placed := TopLevelStatements(command, cwd, home); placed && len(statements) != 0 {
		return statements
	}
	return []PlacedStatement{{Command: command, Dir: cwd, User: KnownUser{Name: ActionKnownUser(command, home)}}}
}

// TopLevelStatements splits a ; / && / || list into its statements other
// than its static cd statements, each with the directory it runs in: cd ~ &&
// ln -s .defenseclaw hc && cp a.txt hc/config.yaml runs the ln and the cp in
// ~ (GAP-2522). ok is false when the command does not parse, or a directory
// change is elsewhere or dynamic.
func TopLevelStatements(command, cwd, home string) ([]PlacedStatement, bool) {
	file, parsed := parseShell(command)
	if !parsed {
		return nil, false
	}
	statements, dirs, known := topLevelStatementDirectories(file, cwd, home)
	if !known {
		return nil, false
	}
	out := make([]PlacedStatement, 0, len(statements))
	active := ""
	if strings.Contains(command, "USER") || strings.Contains(command, "LOGNAME") {
		active = homeUser(home)
	}
	user := active
	// bound holds the names an earlier statement bound: not the login.
	bound := map[string]bool{}
	for i, stmt := range statements {
		start, end := int(stmt.Pos().Offset()), int(stmt.End().Offset())
		if start < 0 || end > len(command) || start >= end {
			return nil, false
		}
		// The shell expands the words and redirects of a simple command
		// before it runs, so a binding in it (USER=x, read USER) changes
		// the statements after it; the words of a compound command are read
		// with the value they have where they come, before the first
		// binding in it.
		reads := KnownUser{Name: user}
		if active != "" {
			bindEnd, names := userBindings(stmt, home, 0, true)
			if user == "" && statementLoopReadsActive(stmt, home, bound) {
				// A for or select loop whose list holds the login gives its
				// name that login in the iteration that has it, whatever an
				// earlier statement bound (rel-1-0-6:GAP-0681 review 7).
				reads = KnownUser{Name: active}
			} else if user != "" && len(names) != 0 {
				if _, simple := stmt.Cmd.(*syntax.CallExpr); !simple {
					reads.Until = max(bindEnd-start, 1)
				}
			}
			if len(names) != 0 {
				user = ""
			}
			for name := range names {
				bound[name] = true
			}
		}
		out = append(out, PlacedStatement{Command: command[start:end], Dir: dirs[i], User: reads})
	}
	return out, true
}

// ChangesDirectory reports a command that may run cd, pushd or popd as a
// program word (tactics.RunsProgram over cdPrograms: past assignments and
// wrappers, in lists, pipelines, subshells and the scripts handed to sh -c
// or eval, and fail closed on a word whose program is uncertain). It is the
// gate of every reading that places the statements of a list in the folder
// a directory change leads to (TopLevelStatements): the letters cd, pushd or
// popd inside a path, a hash or another word (a fixture root 1cd7970ba0a3,
// abcd, xpushd.txt) change no directory and turn no such reading on, so they
// cannot change a verdict or its severity (rel-1-0-10:GAP-1014).
func ChangesDirectory(command string) bool {
	return tactics.RunsProgram(command, cdPrograms...)
}

// statementLoopReadsActive reports a statement that is a for or select loop
// over USER or LOGNAME whose list can hold the active login, given the
// names the statements before it bound.
func statementLoopReadsActive(stmt *syntax.Stmt, home string, bound map[string]bool) bool {
	loop, ok := stmt.Cmd.(*syntax.ForClause)
	if !ok {
		return false
	}
	iter, ok := loop.Loop.(*syntax.WordIter)
	return ok && iter.Name != nil && (iter.Name.Value == "USER" || iter.Name.Value == "LOGNAME") &&
		loopListReadsActive(iter, home, bound)
}

// plainWrappedChild returns the index of the program word that a chain of
// static prefix wrappers at words[0] runs with the same directory and the
// same program resolution, as a static word.
func plainWrappedChild(words []string, static []bool) (int, bool) {
	run, ok := actionfacts.StaticPrefixWrapperChild(words, static)
	if !ok || run.Dir != "" || run.DirUnknown || run.ChangesResolution ||
		run.Index >= len(words) || !static[run.Index] || words[run.Index] == "" {
		return 0, false
	}
	return run.Index, true
}

// staticChangedDirectoryLink handles one ordered cd/link/write chain. The
// physical cd target fixes the link's name without guessing about other shell
// control flow. The hook cannot see the CDPATH of the agent's shell, which
// startup files may set without exporting it, so only an absolute or ./
// operand without dot-dot names a proven directory. After any other cd the
// shell may stand in a directory the hook cannot name, where the new link or a
// link already there may lead the write to a protected file, so the chain is
// not accepted and the link scope stays opaque.
func staticChangedDirectoryLink(file *syntax.File, cwd, home string) (*syntax.CallExpr, string) {
	if len(file.Stmts) != 1 {
		return nil, ""
	}
	var statements []*syntax.Stmt
	var flatten func(*syntax.Stmt) bool
	flatten = func(stmt *syntax.Stmt) bool {
		if stmt == nil || stmt.Background || stmt.Negated {
			return false
		}
		if pair, ok := stmt.Cmd.(*syntax.BinaryCmd); ok {
			return len(stmt.Redirs) == 0 && pair.Op == syntax.AndStmt && flatten(pair.X) && flatten(pair.Y)
		}
		statements = append(statements, stmt)
		return len(statements) <= 3
	}
	if !flatten(file.Stmts[0]) || len(statements) != 3 {
		return nil, ""
	}
	first, firstOK := statements[0].Cmd.(*syntax.CallExpr)
	second, secondOK := statements[1].Cmd.(*syntax.CallExpr)
	third, thirdOK := statements[2].Cmd.(*syntax.CallExpr)
	if !firstOK || !secondOK || !thirdOK || len(statements[0].Redirs) != 0 || len(statements[1].Redirs) != 0 ||
		len(first.Assigns) != 0 || len(first.Args) != 2 ||
		len(second.Assigns) != 0 || len(second.Args) != 4 || len(third.Assigns) != 0 || len(third.Args) == 0 {
		return nil, ""
	}
	cd, cdOK := StaticWord(first.Args[0], home)
	path, pathOK := StaticWord(first.Args[1], home)
	link, linkOK := StaticWord(second.Args[0], home)
	option, optionOK := StaticWord(second.Args[1], home)
	writer, writerOK := StaticWord(third.Args[0], home)
	if !cdOK || cd != "cd" || !pathOK || path == "" || strings.HasPrefix(path, "-") || !cdBypassesSearchPath(path) ||
		!linkOK || !slices.Contains(linkPrograms, programBase(link)) || !optionOK || option != "-s" ||
		!writerOK || writer != "echo" || len(statements[2].Redirs) != 1 {
		return nil, ""
	}
	for _, word := range second.Args[2:] {
		if _, static := StaticWord(word, home); !static {
			return nil, ""
		}
	}
	changed, ok := ResolveWriteTarget(OperandPath(path, cwd))
	if !ok {
		return nil, ""
	}
	info, err := pathStat(changed)
	if err != nil || !info.IsDir() {
		return nil, ""
	}
	return second, changed
}

// cdBypassesSearchPath reports a cd operand that Bash resolves without CDPATH
// and without logical dot-dot processing against the event cwd.
func cdBypassesSearchPath(path string) bool {
	if !filepath.IsAbs(path) && path != "." && !strings.HasPrefix(path, "./") {
		return false
	}
	for _, component := range strings.Split(filepath.ToSlash(path), "/") {
		if component == ".." {
			return false
		}
	}
	return true
}

// dataPrograms only print, search or count text, so link API text in their
// arguments or here-documents is data, not code (GAP-1536).
var dataPrograms = []string{"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "cat", "head", "tail",
	"wc", "sort", "uniq", "cut", "tr", "nl", "less", "more"}

// opaqueLinkText reports link API text that the command may run. Only a
// command made of data programs alone, without substitutions, is exempt: an
// interpreter may read the text from an argument, a here-document, a pipe or
// a file the command writes, under any name or wrapper.
func opaqueLinkText(file *syntax.File, command, home string) bool {
	// Skip the automaton over a long command without its literals (GAP-2279).
	if !rxprefilter.MayMatch(opaqueLink, command) || !opaqueLink.MatchString(command) {
		return false
	}
	for _, stmt := range file.Stmts {
		if !dataStatement(stmt, home) {
			return true
		}
	}
	return false
}

// newItemLinkText reports a New-Item link the command may run that
// opaqueLinkText does not spell (-Ty, an en dash, -ItemType:): a New-Item
// call that may make a link however its parameters are spelled, outside a
// command of data programs alone (rel-1-0-10:GAP-0849). It is read as the
// -ItemType spelling is: as its twin, else opaque.
func newItemLinkText(file *syntax.File, command, home string) bool {
	if !commandNewItemLinkSpelled(command) {
		return false
	}
	for _, stmt := range file.Stmts {
		if !dataStatement(stmt, home) {
			return true
		}
	}
	return false
}

func dataStatement(stmt *syntax.Stmt, home string) bool {
	if stmt == nil || stmt.Background || stmt.Cmd == nil {
		return false
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		if !dataStatement(cmd.X, home) || !dataStatement(cmd.Y, home) {
			return false
		}
	case *syntax.CallExpr:
		if len(cmd.Assigns) > 0 || len(cmd.Args) == 0 {
			return false
		}
		program, static := StaticWord(cmd.Args[0], home)
		if !static || !slices.Contains(dataPrograms, programBase(program)) {
			return false
		}
	default:
		return false
	}
	plain := true
	syntax.Walk(stmt, func(node syntax.Node) bool {
		switch node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			plain = false
		}
		return plain
	})
	return plain
}

// linearShellStatements excludes loops, subshells, and command substitutions:
// their execution order can differ from source order.
func linearShellStatements(file *syntax.File) ([]*syntax.Stmt, bool) {
	var statements []*syntax.Stmt
	var collect func(*syntax.Stmt) bool
	collect = func(stmt *syntax.Stmt) bool {
		if stmt == nil || stmt.Background || stmt.Negated {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			if cmd.Op != syntax.AndStmt && cmd.Op != syntax.OrStmt {
				return false
			}
			return collect(cmd.X) && collect(cmd.Y)
		case *syntax.CallExpr:
			plain := true
			syntax.Walk(cmd, func(node syntax.Node) bool {
				switch node.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst:
					plain = false
					return false
				}
				return true
			})
			if !plain {
				return false
			}
			statements = append(statements, stmt)
			return true
		}
		return false
	}
	for _, stmt := range file.Stmts {
		if !collect(stmt) {
			return nil, false
		}
	}
	slices.SortFunc(statements, func(a, b *syntax.Stmt) int {
		return int(a.Pos().Offset()) - int(b.Pos().Offset())
	})
	return statements, true
}

// RedirectOccurrence is one shell redirect in source order. The safety bit
// belongs to that occurrence, even when a later writer names the same path.
type RedirectOccurrence struct {
	Path     string
	Safe     bool
	Absolute bool // the redirect word begins with a static literal root
	// NoInnerCommand proves that this redirect's own statement evaluates no
	// nested command before opening the file. Earlier statements are separate.
	NoInnerCommand bool
	// OwnCopy: the write is a copy call writing its own destination, which
	// may skip that call own copy scope (GAP-2579).
	OwnCopy bool
}

// SafeShellRedirectOccurrences reports redirects opened before any command
// in the line can create a link. An extracting command's own redirect opens
// before extraction begins.
func SafeShellRedirectOccurrences(command, cwd, home string) []RedirectOccurrence {
	return SafeShellRedirectOccurrencesWithFacts(command, cwd, home, nil)
}

// SafeShellRedirectOccurrencesWithFacts uses client source facts when the
// gateway cannot inspect a copy source in the user home.
func SafeShellRedirectOccurrencesWithFacts(command, cwd, home string, facts map[string]string) []RedirectOccurrence {
	operands, parsed, _ := ShellWriteOperands(command, cwd, home)
	if !parsed {
		return nil
	}
	result := make([]RedirectOccurrence, len(operands))
	for i, path := range operands {
		result[i].Path = path
	}
	file, ok := parseShell(command)
	if !ok {
		return result
	}
	// Only rsync can make the anchored absolute copy scope below. Keep the
	// extra redirect walk off every other hook call.
	if len(result) > 0 && strings.Contains(command, "rsync") {
		// Record absolute redirect words even when a pipeline makes the linear
		// before-link proof unavailable. Only the static occurrence gets the
		// narrow absolute-scope proof; expanded words keep their own hold.
		absolute, seen := map[string]bool{}, map[string]bool{}
		descriptorOut := false
		env := expand.ListEnviron("HOME=" + strings.TrimRight(home, "/"))
		syntax.Walk(file, func(node syntax.Node) bool {
			redirect, ok := node.(*syntax.Redirect)
			if !ok || redirect.Word == nil {
				return true
			}
			switch redirect.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
			case syntax.DplOut:
				descriptorOut = true
				return true
			default:
				return true
			}
			word, static := staticShellWord(redirect.Word, env, home != "")
			if !static {
				return true
			}
			if word == "" {
				return true
			}
			path := OperandPath(word, cwd)
			if !seen[path] {
				absolute[path] = filepath.IsAbs(word) && rootLiteralWord(redirect.Word)
			}
			seen[path] = true
			absolute[path] = absolute[path] && filepath.IsAbs(word) && rootLiteralWord(redirect.Word)
			return true
		})
		if !descriptorOut {
			for i := range result {
				result[i].Absolute = seen[result[i].Path] && absolute[result[i].Path]
			}
		}
	}
	statements, linear := linearShellStatements(file)
	if !linear {
		return result
	}
	seenLink, moved, index := false, false, 0
	for _, stmt := range statements {
		inner := false
		syntax.Walk(stmt, func(node syntax.Node) bool {
			switch node.(type) {
			case *syntax.CmdSubst, *syntax.ProcSubst:
				inner = true
				return false
			}
			return true
		})
		for _, redirect := range stmt.Redirs {
			switch redirect.Op {
			case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
			default:
				continue
			}
			path, static := StaticWord(redirect.Word, home)
			if !static || path == "" {
				continue
			}
			path = OperandPath(path, cwd)
			if index < len(result) && result[index].Path == path {
				result[index].NoInnerCommand = !inner
				result[index].Safe = !seenLink && !inner
			}
			index++
		}
		start, end := int(stmt.Pos().Offset()), int(stmt.End().Offset())
		if start < 0 || end > len(command) || start >= end {
			seenLink = true
			continue
		}
		site := commandLinksWithFacts(command[start:end], cwd, home, facts, false)
		seenLink = seenLink || !site.known || len(site.aliases) > 0
		// Reading this statement alone can see a plain tar file even when
		// an earlier statement will replace it before extraction. Use the
		// whole command's prefix rule before treating a later redirect as
		// safe from links made by the extraction.
		if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			program, fixed := StaticWord(call.Args[0], home)
			if fixed && slices.Contains([]string{"tar", "gtar", "bsdtar"}, programBase(program)) &&
				!onlyDirectoryStatementsBefore(file, call, home) {
				args := make([]string, 0, len(call.Args)-1)
				static := make([]bool, 0, len(call.Args)-1)
				for _, word := range call.Args[1:] {
					value, known := StaticWord(word, home)
					args, static = append(args, value), append(static, known)
				}
				_, _, extract, ok := tarScan(args, static, cwd)
				seenLink = seenLink || ok && extract
			}
		}
		// Each statement is read in the starting directory; after a
		// directory change a copy may read another source (cd ~ && cp -a
		// linked linked-bak copies a link the starting directory does not
		// hold), so a copy there proves no later redirect safe.
		seenLink = seenLink || moved && len(site.copyDestinations) > 0
		moved = moved || tactics.RunsProgram(command[start:end], cdPrograms...)
	}
	return result
}

// ArchiveBeforeWrite reports an extraction followed by a shell redirect.
// The redirect on the extracting statement itself opens before extraction.
func ArchiveBeforeWrite(command, home string) bool {
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	statements, linear := linearShellStatements(file)
	if !linear {
		return false
	}
	extracted := false
	for _, stmt := range statements {
		if extracted {
			for _, redirect := range stmt.Redirs {
				switch redirect.Op {
				case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
					return true
				}
			}
		}
		call := stmt.Cmd.(*syntax.CallExpr)
		if len(call.Args) == 0 {
			continue
		}
		words := make([]string, len(call.Args))
		static := make([]bool, len(call.Args))
		for i, arg := range call.Args {
			words[i], static[i] = StaticWord(arg, home)
		}
		program := programBase(words[0])
		if slices.Contains(multicallPrograms, program) && len(words) > 1 {
			words, static = words[1:], static[1:]
			program = programBase(words[0])
		}
		if slices.Contains(archivePrograms, program) && program != "rsync" &&
			!archiveCopiesLinks(program, words[1:], static[1:]) &&
			(slices.Contains(static[1:], false) || archiveMayLink(program, words[1:], static[1:])) {
			extracted = true
		}
	}
	return false
}

// Links are the links one shell command creates, read as Resolve reads them.
type Links struct {
	links     shellLinks
	protected protectedFiles
}

// CommandLinks reads the links that the shell command of a tool call
// creates. The command of an apply_patch tool is a patch envelope, not shell.
func CommandLinks(tool, command, cwd, home string) Links {
	return CommandLinksWithFacts(tool, command, cwd, home, nil)
}

// CommandLinksWithFacts uses copy-source link evidence from the user-side hook.
func CommandLinksWithFacts(tool, command, cwd, home string, facts map[string]string) Links {
	return commandLinksWithGuestFacts(tool, command, cwd, home, facts, false)
}

// CommandLinksWithDialectAndFacts binds a PowerShell Copy-Item before the
// POSIX link reader sees its cp alias. A POSIX cp retains GNU option grammar.
func CommandLinksWithDialectAndFacts(tool, command, cwd, home string, dialect actionfacts.Dialect, facts map[string]string) Links {
	if dialect == actionfacts.DialectPowerShell && runtime.GOOS == "windows" && filepath.IsAbs(cwd) {
		command = powerShellCopyLinkTwin(command)
	}
	return commandLinksWithGuestFacts(tool, command, cwd, home, facts, false)
}

// GuestCommandLinksWithFacts places a Linux guest's same-command links in its
// namespace on every gateway OS. It is used only for guest write proof.
func GuestCommandLinksWithFacts(tool, command, cwd, home string, facts map[string]string) Links {
	return commandLinksWithGuestFacts(tool, command, cwd, home, facts, true)
}

func GuestCommandLinksWithDialectAndFacts(tool, command, cwd, home string, dialect actionfacts.Dialect, facts map[string]string) Links {
	if dialect == actionfacts.DialectPowerShell && runtime.GOOS == "windows" && filepath.IsAbs(cwd) {
		command = powerShellCopyLinkTwin(command)
	}
	return commandLinksWithGuestFacts(tool, command, cwd, home, facts, true)
}

func commandLinksWithGuestFacts(tool, command, cwd, home string, facts map[string]string, guest bool) Links {
	if command == "" || isApplyPatchToolName(tool) {
		return Links{links: shellLinks{known: true}}
	}
	var shell shellLinks
	if guest {
		shell = guestCommandLinksWithFacts(command, cwd, home, facts)
	} else {
		shell = commandLinksWithFacts(command, cwd, home, facts, false)
	}
	links := Links{links: shell}
	if len(links.links.aliases) > 0 {
		links.protected = newProtectedFiles(home)
	}
	return links
}

// OpaqueTargetWithFacts reports whether an unreadable link operation can
// affect path. Such operations include a wrapper or multicall binary running
// ln, an interpreter or Windows link call, an archive or sync link option, or
// an mv or relative cd with a link. Archive and copy scopes narrow the
// affected paths; ownCopy excludes the scope of the copy statement that writes
// path as its own destination. A program word that is not static alone does
// not count (GAP-1523). facts carries the managed hook client's
// OpaqueScopeFactPrefix entries for a gateway that cannot walk the user's
// home; nil keeps the local walk as the only evidence.
func (l Links) OpaqueTargetWithFacts(path string, ownCopy bool, facts map[string]string) bool {
	path = linksDrivePath(path)
	if ownCopy {
		return l.links.opaqueTargetWithFacts(path, path, facts)
	}
	return l.links.opaqueTargetWithFacts(path, "", facts)
}

// AbsoluteRedirectOutsideCDScopes proves that an absolute redirect is
// outside every fixed absolute copy scope. A cd can move relative writes,
// but cannot move the redirect or the copy destination. A pre-existing link
// into a scope is checked by the same bounded path resolver.
func (l Links) AbsoluteRedirectOutsideCDScopes(path string, facts map[string]string) bool {
	if !l.links.cdOnlyGlobal || !filepath.IsAbs(path) {
		return false
	}
	scoped := l.links
	scoped.globalOpaque, scoped.globalOther = false, false
	if scoped.opaqueTargetWithFacts(path, "", facts) {
		return false
	}
	resolved, ok := ResolveWriteTarget(path)
	return ok && !scoped.opaqueTargetWithFacts(resolved, "", facts)
}

// SplitOpaqueScopeFacts separates the OpaqueScopeFactPrefix entries from the
// rest of a decoded map. The identity facts (InstructionIdentityKey,
// FileIdentitiesKey, LoadedIdentityPrefix) are for the cognitive-file proof
// only and are in neither. targets is returned unchanged when it has neither
// kind of entry.
func SplitOpaqueScopeFacts(targets map[string]string) (rest, facts map[string]string) {
	identity := false
	for key, value := range targets {
		if strings.HasPrefix(key, OpaqueScopeFactPrefix) {
			if facts == nil {
				facts = make(map[string]string)
			}
			facts[key] = value
		}
		identity = identity || clientIdentityFact(key)
	}
	if facts == nil && !identity {
		return targets, nil
	}
	rest = make(map[string]string, len(targets)-len(facts))
	for key, value := range targets {
		if !strings.HasPrefix(key, OpaqueScopeFactPrefix) && !clientIdentityFact(key) {
			rest[key] = value
		}
	}
	return rest, facts
}

// Known reports that the command's link operations were all read, so Target
// answers each name as the user-side hook's Resolve does.
func (l Links) Known() bool {
	return l.links.known && !l.links.opaque
}

// KnownOutsideScopes reports that Target answers path as the user-side
// hook Resolve does: every link operation was read, and only copy or archive
// scopes, none of which can reach path, keep the links from being known. The
// hook client resolves such an operand through the links (GAP-2582).
func (l Links) KnownOutsideScopes(path string, ownCopy bool, facts map[string]string) bool {
	if l.Known() || l.links.linkNameOnly[filepath.Clean(path)] {
		return true
	}
	return !l.links.unread && !l.links.globalOpaque && !l.OpaqueTargetWithFacts(path, ownCopy, facts)
}

// PlacedCopyDestinations returns the copy destinations of the command, at
// the directories the statement walk placed their calls in, that the cp
// destination word names: the absolute word itself, or a relative word with
// no .. step read in one of those directories. A path fact read in the
// starting directory names the destination of a copy after cd elsewhere;
// these are the names the copy writes (GAP-2579).
func (l Links) PlacedCopyDestinations(word string) []string {
	if word == "" || hasDotDotStep(word) {
		return nil
	}
	clean := filepath.Clean(word)
	if clean == "." {
		return nil
	}
	var out []string
	for _, destination := range l.links.copyDestinations {
		if destination == clean || !filepath.IsAbs(clean) && strings.HasSuffix(destination, string(filepath.Separator)+clean) {
			if !slices.Contains(out, destination) {
				out = append(out, destination)
			}
		}
	}
	return out
}

// IsCopyDestination reports a copy destination of the command, placed as
// the statement walk places its call.
func (l Links) IsCopyDestination(path string) bool {
	return slices.Contains(l.links.copyDestinations, linksDrivePath(path))
}

// linksDrivePath spells a Windows drive path as the link reading records its
// scopes and copy destinations (backslashes, cleaned). The gateway reads a
// Git Bash operand as C:/x/y, so env -C ~ cp -r project project-bak was not
// its own copy destination and the copy of a project holding a link to the
// keys file blocked on Windows only (rel-1-0-4:GAP-2579). Elsewhere, and for
// any other path, it is path.
func linksDrivePath(path string) string {
	if runtime.GOOS == "windows" && filepath.VolumeName(path) != "" {
		return filepath.Clean(path)
	}
	return path
}

// Target maps an absolute write operand through the links the command
// creates as Resolve does: a name that reaches one of the user's
// authorized-keys files maps to that file. ok is false when one of the names
// cannot be resolved.
func (l Links) Target(path string) (string, bool) {
	if len(l.links.aliases) == 0 {
		return path, true
	}
	return l.links.resolve(path, l.protected)
}

// HasAliases reports that the command makes at least one link whose name
// and target were both read.
func (l Links) HasAliases() bool {
	return len(l.links.aliases) > 0
}

// AliasTargets returns the names path reaches through the links the
// command creates, read lexically (the links do not exist yet when the
// hook runs): ln -s ~/.defenseclaw hc makes <cwd>/hc/config.yaml name
// ~/.defenseclaw/config.yaml (GAP-2522). With entry set, path names a
// directory entry that is removed or replaced (rm, a move), so a link
// named path itself is not followed; a link to one of its directories is.
func (l Links) AliasTargets(path string, entry bool) []string {
	if len(l.links.aliases) == 0 || path == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{filepath.Clean(path): true}
	queue := []string{filepath.Clean(path)}
	for first := true; len(queue) > 0 && len(out) < maxLinkAliasSteps; first = false {
		name := queue[0]
		queue = queue[1:]
		for _, alias := range l.links.aliases {
			rest, under := cutPathPrefix(name, alias.name)
			if !under || first && entry && rest == "" {
				continue
			}
			next := alias.target
			if rest != "" {
				next += string(filepath.Separator) + rest
			}
			next = filepath.Clean(next)
			if seen[next] {
				continue
			}
			seen[next] = true
			out = append(out, next)
			queue = append(queue, next)
		}
	}
	return out
}

// GuestAliasTargets keeps the raw link text until the guest-owned root has
// been folded. A host Clean would erase root/.. before the guest can judge it.
// Only the guest write proof uses this reading; other callers retain the
// established lexical AliasTargets behavior.
func (l Links) GuestAliasTargets(path string, entry bool) []string {
	if len(l.links.aliases) == 0 || path == "" {
		return nil
	}
	var out []string
	// Keep a dot-dot after a command-created link: the kernel applies it
	// after following the link, not against its lexical parent.
	seen := map[string]bool{path: true}
	queue := []string{path}
	logicalNames := map[string]string{}
	// The host link walker may place a guest link under the host's physical
	// spelling of its directory (for example /private/tmp on macOS). Match
	// that spelling at the link component, even when the write goes below
	// the link. Keep the guest spelling for relative target text.
	if filepath.IsAbs(path) {
		for _, alias := range l.links.aliases {
			marker := string(filepath.Separator) + filepath.Base(alias.name)
			for offset := 0; offset < len(path) && len(queue) < maxLinkAliasSteps; {
				at := strings.Index(path[offset:], marker)
				if at < 0 {
					break
				}
				at += offset
				end := at + len(marker)
				offset = end
				if end < len(path) && path[end] != filepath.Separator {
					continue
				}
				if dir, ok := ResolveWriteTarget(filepath.Dir(path[:end])); ok {
					physical := filepath.Join(dir, filepath.Base(alias.name)) + path[end:]
					if !seen[physical] {
						seen[physical] = true
						queue = append(queue, physical)
						logicalNames[physical] = path
					}
				}
			}
		}
	}
	roots := len(queue)
	for step := 0; len(queue) > 0 && len(out) < maxLinkAliasSteps; step++ {
		first := step < roots
		name := queue[0]
		queue = queue[1:]
		for _, alias := range l.links.aliases {
			// The guest is Linux even when this gateway host compares
			// names without case. A link named L does not alias l.
			rest, under := strings.CutPrefix(name, alias.name)
			if !under || rest != "" && !strings.HasPrefix(rest, "/") {
				continue
			}
			rest = strings.TrimPrefix(rest, "/")
			if first && entry && rest == "" {
				continue
			}
			// The recorded target is rooted at the guest link name. The
			// host may also record a physical alias (/private/tmp for /tmp);
			// deriving relative text from that physical name changes what
			// a Linux guest would open.
			next := alias.target
			if logical := logicalNames[name]; logical != "" && logical != name &&
				alias.text != "" && !filepath.IsAbs(alias.text) {
				// Host-walk aliases may be rooted in the host's physical
				// directory. Rebase relative link text on the guest's
				// logical name, including a suffix below the link.
				logicalLink := strings.TrimSuffix(logical, rest)
				logicalLink = strings.TrimSuffix(logicalLink, "/")
				next = filepath.Dir(logicalLink) + "/" + alias.text
			}
			if rest != "" {
				next += string(filepath.Separator) + rest
			}
			next = GuestOwnRootPath(next)
			out = append(out, next)
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
			if len(out) >= maxLinkAliasSteps {
				break
			}
		}
	}
	return out
}

// copyLinkOptions reports a cp call with a static link option, and one with
// a word that is not static and may expand to an option.
func copyLinkOptions(args []*syntax.Word, words []string, static []bool) (option, dynamic bool) {
	for i, word := range words {
		if !static[i] {
			lit, isLit := args[i].Parts[0].(*syntax.Lit)
			dynamic = dynamic || !isLit || strings.HasPrefix(lit.Value, "-")
			continue
		}
		if word == "--" {
			break
		}
		option = option || copyLinkOption.MatchString(word)
	}
	return option, dynamic
}

// quotedDynamicCopySource accepts only a single scalar shell parameter or a
// single command substitution, alone in double quotes. Double quoting makes
// its expansion one argv word, including when its value contains spaces or
// starts with a dash. A substitution runs its own commands, and the walk that
// reads the call reads them as calls of their own (a link made inside it is a
// link of the command); only the word they produce is the source.
func quotedDynamicCopySource(word *syntax.Word) bool {
	if word == nil || len(word.Parts) != 1 {
		return false
	}
	quoted, ok := word.Parts[0].(*syntax.DblQuoted)
	if !ok || len(quoted.Parts) != 1 {
		return false
	}
	if _, substitution := quoted.Parts[0].(*syntax.CmdSubst); substitution {
		return true
	}
	param, ok := quoted.Parts[0].(*syntax.ParamExp)
	if !ok || param.Param == nil || param.Excl || param.Length || param.Width || param.IsSet ||
		param.Index != nil || param.Slice != nil || param.Repl != nil || param.Names != 0 ||
		param.Exp != nil || param.Flags != nil || param.NestedParam != nil || len(param.Modifiers) != 0 {
		return false
	}
	name := param.Param.Value
	if name == "" {
		return false
	}
	for i, ch := range name {
		if ch != '_' && (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') &&
			(i == 0 || ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

// QuotedDynamicCopyDestinations lists the fixed destinations of cp calls
// whose only source is a quoted scalar parameter, or an unquoted one with a
// known plain value (knownWordParameterUses). The source is one argv
// word; an option value cannot turn the fixed destination into a write
// somewhere else because it leaves cp without a source operand.
func QuotedDynamicCopyDestinations(command, cwd, home string) []string {
	if !mayHaveKnownCopyWord(command) {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	var destinations []string
	// A fixed destination is independently placed by commandLinksRead.
	// The known-source check here only needs bindings valid without a
	// directory-specific placed call (rel-1-0-6:GAP-0416).
	knownWords := knownWordParameterUsesAt(command, file, home, cdEnterable(cwd, nil, false), nil)
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) != 3 || !quotedDynamicCopySource(call.Args[1]) && !knownWords[call.Args[1]] {
			return true
		}
		program, programOK := StaticWord(call.Args[0], home)
		dest, destOK := StaticWord(call.Args[2], home)
		if programOK && slices.Contains(copyPrograms, programBase(program)) &&
			destOK && dest != "" && !strings.HasPrefix(dest, "-") {
			destinations = append(destinations, OperandPath(dest, cwd))
		}
		return true
	})
	return destinations
}

// DynamicCopyProtectedBasename reports a copy whose source can expand to an
// option that selects a directory while the final fixed word names a key file.
func DynamicCopyProtectedBasename(command, home string) bool {
	file, ok := parseShell(command)
	if !ok {
		return false
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 3 || found {
			return !found
		}
		program, static := StaticWord(call.Args[0], home)
		if !static || !slices.Contains(copyPrograms, programBase(program)) {
			return true
		}
		last, static := StaticWord(call.Args[len(call.Args)-1], home)
		if !static {
			return true
		}
		base := filepath.Base(last)
		if base != "authorized_keys" && base != "authorized_keys2" {
			return true
		}
		for _, arg := range call.Args[1 : len(call.Args)-1] {
			if _, static := StaticWord(arg, home); !static {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// ProcCWDWriteOperand identifies proc cwd aliases whose meaning depends on
// the process opening the path.
func ProcCWDWriteOperand(path string) bool {
	if !strings.HasPrefix(path, "/proc/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/proc/"), "/")
	if len(parts) < 2 || parts[1] != "cwd" {
		return false
	}
	if parts[0] == "self" {
		return true
	}
	if parts[0] == "" {
		return false
	}
	for _, ch := range parts[0] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// archiveCopyDestination reads the final destination of an rsync, pax, or
// cpio copy. Their operand grammar differs from cp's option grammar.
func archiveCopyDestination(args []string, static []bool, cwd string) string {
	if word := archiveCopyDestinationWord(args, static); word != "" {
		return copyDestinationPath(word, cwd, nil)
	}
	return ""
}

// archiveCopyDestinationWord is the destination word archiveCopyDestination
// places, as written.
func archiveCopyDestinationWord(args []string, static []bool) string {
	for i := len(args) - 1; i >= 0; i-- {
		if !static[i] {
			return ""
		}
		if args[i] == "--" {
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

// gitMaterializationScope identifies worktree operations that can install a
// link whose name is not available from the shell command. A fixed clone
// destination narrows the uncertainty; worktree updates can change any name
// in the repository, even when -C starts Git in a subdirectory.
//
// Only a materializing subcommand (clone or a worktree update) installs a
// link. Global options that redirect the repository or worktree, or that the
// parser does not know, only matter once such a subcommand is found, so the
// scan reaches the subcommand before it decides. A read subcommand such as
// show, diff or log installs no link whatever the global options are; the
// joined -C<path>, --git-dir=<path> and --bare forms are read the same way as
// their spaced spellings so they no longer force a global opaque scope.
func gitMaterializationScope(args []string, static []bool, cwd string) (string, bool) {
	working := cwd
	scopeUnknown := false
	for i := 0; i < len(args); i++ {
		if !static[i] {
			return working, true
		}
		arg := args[i]
		switch {
		case arg == "-C" || arg == "--chdir":
			i++
			if i >= len(args) || !static[i] || args[i] == "" {
				return "", true
			}
			working = OperandPath(args[i], working)
			continue
		case strings.HasPrefix(arg, "-C") && len(arg) > 2:
			working = OperandPath(arg[2:], working)
			continue
		case arg == "-c" || arg == "--config-env":
			i++
			if i >= len(args) || !static[i] {
				return "", true
			}
			if gitConfigRedirectsTree(args[i]) {
				scopeUnknown = true
			}
			continue
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			if gitConfigRedirectsTree(arg[len("-c"):]) {
				scopeUnknown = true
			}
			continue
		case arg == "--git-dir" || arg == "--work-tree" ||
			arg == "--namespace" || arg == "--super-prefix":
			i++
			if i >= len(args) || !static[i] {
				return "", true
			}
			// The repository or worktree can be redirected by these options.
			scopeUnknown = true
			continue
		case strings.HasPrefix(arg, "--git-dir=") || strings.HasPrefix(arg, "--work-tree=") ||
			strings.HasPrefix(arg, "--namespace=") || strings.HasPrefix(arg, "--super-prefix="):
			scopeUnknown = true
			continue
		case strings.HasPrefix(arg, "-"):
			// An unknown global option may redirect the worktree, so the scope
			// is unknown; only a materializing subcommand installs a link.
			scopeUnknown = true
			continue
		}
		switch arg {
		case "clone":
			// Clone's final operand is a destination only when both source and
			// destination are explicit ordinary operands. Otherwise the name
			// depends on Git's option and URL grammar.
			if scopeUnknown {
				return "", true
			}
			if len(args)-i == 3 && static[i+1] && static[i+2] &&
				!strings.HasPrefix(args[i+1], "-") && !strings.HasPrefix(args[i+2], "-") {
				return OperandPath(args[i+2], working), true
			}
			return working, true
		case "checkout", "switch", "pull", "apply", "restore", "reset", "merge", "rebase", "cherry-pick", "am":
			if scopeUnknown {
				return "", true
			}
			return gitWorktreeRoot(working), true
		default:
			// A read or inspection subcommand (show, diff, log, config, ...)
			// installs no link, whatever the global options were.
			return "", false
		}
	}
	return "", false
}

// gitConfigRedirectsTree reports a -c/--config-env assignment that can move the
// repository's worktree or make it bare, changing where a later write lands.
func gitConfigRedirectsTree(assignment string) bool {
	option := strings.ToLower(assignment)
	return strings.HasPrefix(option, "core.worktree=") || strings.HasPrefix(option, "core.bare=")
}

// gitWorktreeRoot uses the nearest .git marker, as Git does for a worktree
// update from a subdirectory. Resolve directory aliases to the physical tree
// used by the write-path proof; if no worktree is found, the scope is global.
func gitWorktreeRoot(working string) string {
	working = filepath.Clean(working)
	resolved, err := pathEvalSymlinks(working)
	if err != nil {
		return ""
	}
	working = resolved
	for dir, depth := working, 0; depth < 64; dir, depth = filepath.Dir(dir), depth+1 {
		marker, err := pathLstat(filepath.Join(dir, ".git"))
		if err == nil {
			if marker.IsDir() || marker.Mode().IsRegular() {
				return dir
			}
			return ""
		}
		if !os.IsNotExist(err) || filepath.Dir(dir) == dir {
			return ""
		}
	}
	return ""
}

// cpOperands reads the options that can change source and destination
// positions. Unknown or dynamic options make the destination unbounded.
type cpOperandsResult struct {
	sources     []string
	destination string
	preserves   bool
	hard        bool
	symbolic    bool
	noTargetDir bool
	targetDir   bool
	// dereference: -L, -H or --dereference follows a source link, so the
	// copy is not a copy of the link. parents: --parents names the copy
	// after the whole source path.
	dereference bool
	parents     bool
	ok          bool
}

func cpOperands(args []string, static []bool) cpOperandsResult {
	var result cpOperandsResult
	var operands []string
	targetDir := ""
	options := true
	for i := 0; i < len(args); i++ {
		if !static[i] {
			return cpOperandsResult{preserves: true}
		}
		arg := args[i]
		if options && arg == "--" {
			options = false
			continue
		}
		if !options || arg == "-" || !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, value, joined := strings.Cut(arg[2:], "=")
			option, unique := longOption(name, cpLongOptions)
			if !unique || option == "" {
				return cpOperandsResult{preserves: true}
			}
			switch option {
			case "archive", "recursive", "no-dereference":
				result.preserves = true
			case "link":
				if joined {
					return cpOperandsResult{preserves: true}
				}
				result.hard = true
			case "symbolic-link":
				if joined {
					return cpOperandsResult{preserves: true}
				}
				result.symbolic = true
			case "no-target-directory":
				if joined {
					return cpOperandsResult{preserves: true}
				}
				result.noTargetDir = true
			case "preserve":
				if joined && (value == "links" || strings.Contains(","+value+",", ",links,")) {
					result.preserves = true
				}
			case "target-directory", "suffix":
				if !joined {
					i++
					if i >= len(args) || !static[i] {
						return cpOperandsResult{preserves: true}
					}
					value = args[i]
				}
				if value == "" {
					return cpOperandsResult{preserves: true}
				}
				if option == "target-directory" {
					targetDir = value
				}
			case "no-preserve", "sparse", "reflink", "backup", "update", "context":
				// These take only an optional joined value.
			default:
				if joined {
					return cpOperandsResult{preserves: true}
				}
				switch option {
				case "dereference":
					result.dereference = true
				case "parents":
					result.parents = true
				}
			}
			continue
		}
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'a', 'P', 'd', 'r', 'R':
				result.preserves = true
			case 'H', 'L':
				result.dereference = true
			case 'l':
				result.hard = true
			case 's':
				result.symbolic = true
			case 'T':
				result.noTargetDir = true
			case 't', 'S':
				value := arg[j+1:]
				if value == "" {
					i++
					if i >= len(args) || !static[i] {
						return cpOperandsResult{preserves: true}
					}
					value = args[i]
				}
				if value == "" {
					return cpOperandsResult{preserves: true}
				}
				if arg[j] == 't' {
					targetDir = value
				}
				j = len(arg)
			case 'b', 'c', 'f', 'i', 'n', 'N', 'p', 'u', 'v', 'x', 'X', 'Z':
			default:
				return cpOperandsResult{preserves: true}
			}
		}
	}
	if targetDir != "" {
		if len(operands) == 0 || result.noTargetDir {
			return cpOperandsResult{preserves: result.preserves}
		}
		result.sources, result.destination, result.targetDir, result.ok = operands, targetDir, true, true
		return result
	}
	if len(operands) < 2 || result.noTargetDir && len(operands) > 2 {
		return cpOperandsResult{preserves: result.preserves}
	}
	result.sources, result.destination, result.ok = operands[:len(operands)-1], operands[len(operands)-1], true
	return result
}

// treeCopy is a recursive or link-keeping copy: its sources and its
// destination, absolute ("" when it may write anywhere). known is false
// when its sources are not all read.
type treeCopy struct {
	sources     []string
	destination string
	known       bool
}

func cpTreeCopy(args []string, static []bool, dir, destination string) treeCopy {
	parsed := cpOperands(args, static)
	copied := treeCopy{destination: destination, known: parsed.ok}
	for _, source := range parsed.sources {
		copied.sources = append(copied.sources, absolutePath(source, dir))
	}
	return copied
}

// archiveTreeCopy reads the sources of a link-copying rsync, cpio -p or
// pax -rw call as archiveCopiesDiskSymlink does: every static operand but
// the last.
func archiveTreeCopy(args []string, static []bool, dir, destination string) treeCopy {
	copied := treeCopy{destination: destination, known: !slices.Contains(static, false)}
	var operands []string
	for i, arg := range args {
		if static[i] && !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
		}
	}
	if len(operands) < 2 {
		copied.known = false
		return copied
	}
	for _, source := range operands[:len(operands)-1] {
		copied.sources = append(copied.sources, absolutePath(source, dir))
	}
	return copied
}

// copyScopedTrees makes the destination of a recursive or link-keeping copy
// whose source holds, or lies in, an opaque scope (an extraction directory,
// or the copy of one) an opaque copy scope too: the extracted links are
// copied with it, so tar -xf x.tar -C d0 && cp -a d0 e0 && echo k >> e0/k
// may write through one (rel-1-0-6:GAP-0283). The copy's own destination
// keeps its own-copy reading, so the copy alone and reads of it stay
// allowed. A copy whose sources are not read follows any scope.
func (l *shellLinks) copyScopedTrees(copies []treeCopy) {
	done := make([]bool, len(copies))
	for changed := true; changed; {
		changed = false
		for i, copied := range copies {
			if done[i] || len(l.opaqueScopes) == 0 && !l.globalOpaque {
				continue
			}
			reaches := !copied.known || l.globalOpaque
			for _, source := range copied.sources {
				for _, scope := range l.opaqueScopes {
					if scope.path != copied.destination && pathsOverlap(source, scope.path) {
						reaches = true
					}
				}
			}
			if reaches {
				done[i], changed = true, true
				l.unknownCopyIn(copied.destination)
			}
		}
	}
}

// linkCopy is a link-keeping cp call read in dir: its sources, its
// destination, and the names the copy of a source may take there.
type linkCopy struct {
	sources []string
	// sourceFacts: the SourceLinkFactPrefix key of each source, where the
	// copy's disk-link check (cpDiskSymlink) records it.
	sourceFacts []string
	destination string
	// named: a single source copied to the destination name itself.
	// inside: the destination may be a directory that takes the copy
	// under the source's last name.
	named, inside bool
	// diskLinks: for each source, the links on disk at or under it
	// (readDiskLinks).
	diskLinks [][]diskLink
}

// diskLink is a symbolic link on disk at rest under a copy source ("" for
// the source itself) and the target text it stores.
type diskLink struct{ rest, text string }

// SourceLinksFactPrefix keys the hook client's reading of the symbolic links
// at or under a copy source that keeps links (cp -a, -r, -P, -d): a JSON
// list of [rest, text] pairs, rest the name under the source ("" for the
// source itself) and text the target the link stores. The client writes it
// only when it read every link of the source and each names an existing
// entry that is not itself a link. A gateway that cannot see the user's home
// reads the copy as those links at the copy's names (rel-1-0-6:GAP-0274); a
// missing fact keeps the opaque copy scope.
const SourceLinksFactPrefix = "\x00source-links:"

// maxSourceLinks bounds the links one copy source may hold to be read.
const maxSourceLinks = 16

// readDiskLinks fills diskLinks from the source-link facts (a gateway with
// the client's evidence) or the disk (the client, which records the fact,
// and a gateway with no evidence). It returns false when a source's links
// are not all known.
func (c *linkCopy) readDiskLinks(facts map[string]string, record bool) bool {
	c.diskLinks = nil
	for _, key := range c.sourceFacts {
		path := strings.TrimPrefix(key, SourceLinkFactPrefix)
		var found []diskLink
		if !record && facts != nil {
			switch facts[key] {
			case "0":
			case "1":
				value, present := facts[SourceLinksFactPrefix+path]
				if !present {
					return false
				}
				var ok bool
				if found, ok = decodeSourceLinks(value); !ok {
					return false
				}
			default:
				return false
			}
		} else {
			var ok bool
			if found, ok = sourceDiskLinks(path); !ok {
				return false
			}
			if record && facts != nil && len(found) > 0 {
				facts[SourceLinksFactPrefix+path] = encodeSourceLinks(found)
			}
		}
		c.diskLinks = append(c.diskLinks, found)
	}
	return true
}

// sourceDiskLinks reads the symbolic links at or under path on this view of
// the disk. ok is false when path cannot be read, the walk fails or is over
// its bounds, or a link names a missing entry or another link.
func sourceDiskLinks(path string) ([]diskLink, bool) {
	info, err := pathLstat(path)
	if err != nil {
		// The disk-link check read this source as one that may hold a
		// link; a gateway behind ProtectHome sees ENOENT for it.
		return nil, false
	}
	var found []diskLink
	add := func(name, rest string) bool {
		text, err := pathReadlink(name)
		if err != nil || text == "" || len(found) >= maxSourceLinks {
			return false
		}
		target := text
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(name), text)
		}
		if hop, err := pathLstat(target); err != nil || hop.Mode()&os.ModeSymlink != 0 {
			return false
		}
		found = append(found, diskLink{rest: rest, text: text})
		return true
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return found, add(path, "")
	}
	if !info.IsDir() {
		return nil, true
	}
	seen, ok := 0, true
	err = pathWalkDir(path, func(name string, entry fs.DirEntry, err error) error {
		seen++
		if err != nil || seen > 4096 {
			ok = false
			return filepath.SkipAll
		}
		if entry.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		rest, relErr := filepath.Rel(path, name)
		if relErr != nil || !add(name, rest) {
			ok = false
			return filepath.SkipAll
		}
		return nil
	})
	return found, ok && err == nil
}

func encodeSourceLinks(found []diskLink) string {
	pairs := make([][2]string, 0, len(found))
	for _, link := range found {
		pairs = append(pairs, [2]string{link.rest, link.text})
	}
	encoded, _ := json.Marshal(pairs)
	return string(encoded)
}

// decodeSourceLinks reads a SourceLinksFactPrefix value: at most
// maxSourceLinks pairs, each a relative rest without .. and a target text.
func decodeSourceLinks(value string) ([]diskLink, bool) {
	var pairs [][2]string
	if json.Unmarshal([]byte(value), &pairs) != nil || len(pairs) == 0 || len(pairs) > maxSourceLinks {
		return nil, false
	}
	found := make([]diskLink, 0, len(pairs))
	for _, pair := range pairs {
		rest, text := pair[0], pair[1]
		if text == "" || len(text) > MaxWriteTargetPathBytes || len(rest) > MaxWriteTargetPathBytes ||
			filepath.IsAbs(rest) || rest != "" && (filepath.Clean(rest) != rest || rest == ".." ||
			strings.HasPrefix(rest, ".."+string(filepath.Separator))) {
			return nil, false
		}
		found = append(found, diskLink{rest: rest, text: text})
	}
	return found, true
}

// copyDiskLinks records the links a link-keeping copy of sources with
// links on disk makes: each link at the copy's names keeps its text, so a
// relative one names the target its text names from the copy's own
// directory. A link of this command at, under, or naming the source or a
// directory above it keeps the opaque reading.
func (l *shellLinks) copyDiskLinks(copied linkCopy) bool {
	var made []linkAlias
	for i, source := range copied.sources {
		for _, alias := range l.aliases {
			if _, under := cutPathPrefix(alias.name, source); under || pathAtOrUnder(source, filepath.Clean(alias.target)) {
				return false
			}
		}
		var names []string
		if copied.named {
			names = append(names, copied.destination)
		}
		if copied.inside {
			names = append(names, filepath.Join(copied.destination, filepath.Base(source)))
		}
		for _, link := range copied.diskLinks[i] {
			for _, base := range names {
				name := base
				if link.rest != "" {
					name = filepath.Join(base, link.rest)
				}
				target, text := link.text, ""
				if !filepath.IsAbs(target) {
					target, text = filepath.Dir(name)+string(filepath.Separator)+link.text, link.text
				}
				made = append(made, linkAlias{name: name, target: target, text: text})
				if dir, ok := resolveWritePath(filepath.Dir(name), 0); ok {
					if resolved := filepath.Join(dir, filepath.Base(name)); resolved != name {
						made = append(made, linkAlias{name: resolved, target: target, text: text})
					}
				}
			}
		}
	}
	l.aliases = append(l.aliases, made...)
	return true
}

// linkOnlyCopyOperands reads a static cp call that keeps links, does not
// follow them and does not make new ones, in dir.
func linkOnlyCopyOperands(args []string, static []bool, dir string) (linkCopy, bool) {
	parsed := cpOperands(args, static)
	if !parsed.ok || !parsed.preserves || parsed.hard || parsed.symbolic || parsed.dereference || parsed.parents {
		return linkCopy{}, false
	}
	copied := linkCopy{destination: absolutePath(parsed.destination, dir)}
	for _, source := range parsed.sources {
		if strings.HasSuffix(source, "/") || !lnEntryName(source) {
			// A trailing slash copies the directory a link names.
			return linkCopy{}, false
		}
		copied.sources = append(copied.sources, absolutePath(source, dir))
		copied.sourceFacts = append(copied.sourceFacts, SourceLinkFactPrefix+OperandPath(source, dir))
	}
	copied.named = len(parsed.sources) == 1 && !parsed.targetDir
	copied.inside = parsed.targetDir || len(parsed.sources) > 1 || !parsed.noTargetDir
	return copied, true
}

// copyLinks records the links a link-keeping copy makes when every source
// is a name a link of this command takes and the source-link fact (the hook
// client's walk) says no link was at or under it before the command. A
// caller with no facts reads its own walk of the disk, which cpDiskSymlink
// has already made. Each copy keeps the text of every link the command
// makes at that name, so a relative link names the target its text names
// from the copy's own directory.
//
// An entry of the command under a source is copied along under the copy:
// that is the entry ln -s T name records at name/T in case name is a
// directory, which is a real link when the source is a directory the
// command makes (mkdir d && ln -s ~/.ssh/authorized_keys d). A link of the
// command that names the source or a directory above it can put entries
// under the source that no alias lists, so it keeps the opaque reading. It
// returns false when a source is not such a link, its fact is missing or
// not "0", or a target text is not known.
func (l *shellLinks) copyLinks(copied linkCopy, facts map[string]string) bool {
	var made []linkAlias
	for i, source := range copied.sources {
		if facts != nil && facts[copied.sourceFacts[i]] != "0" {
			// Evidence without the fact (an older hook client) or with a
			// disk link: the old opaque copy scope. With no evidence at all
			// the caller walked the disk itself (cpDiskSymlink).
			return false
		}
		var froms []linkAlias
		var rests []string
		at := false
		for _, alias := range l.aliases {
			if pathAtOrUnder(source, filepath.Clean(alias.target)) {
				return false
			}
			rest, under := cutPathPrefix(alias.name, source)
			if !under {
				continue
			}
			if alias.text == ".." {
				return false
			}
			at = at || rest == ""
			froms = append(froms, alias)
			rests = append(rests, rest)
		}
		if !at {
			return false
		}
		var names []string
		if copied.named {
			names = append(names, copied.destination)
		}
		if copied.inside {
			names = append(names, filepath.Join(copied.destination, filepath.Base(source)))
		}
		for j, from := range froms {
			for _, base := range names {
				name := base
				if rests[j] != "" {
					name = filepath.Join(base, rests[j])
				}
				target := from.target
				if from.text != "" {
					target = filepath.Dir(name) + string(filepath.Separator) + from.text
				}
				made = append(made, linkAlias{name: name, target: target, text: from.text})
				if dir, ok := resolveWritePath(filepath.Dir(name), 0); ok {
					if resolved := filepath.Join(dir, filepath.Base(name)); resolved != name {
						made = append(made, linkAlias{name: resolved, target: target, text: from.text})
					}
				}
			}
		}
	}
	l.aliases = append(l.aliases, made...)
	return true
}

func cpDestination(args []string, static []bool, cwd string) string {
	return cpDestinationWith(args, static, cwd, nil)
}

// cpDestinationWith is cpDestination with the links the command makes.
func cpDestinationWith(args []string, static []bool, cwd string, made madeLinks) string {
	parsed := cpOperands(args, static)
	if !parsed.ok {
		return ""
	}
	return copyDestinationPath(parsed.destination, cwd, made)
}

// copyDestinationPath places a copy destination. A destination below a
// process link keeps a following dot-dot raw: the kernel applies it from the
// link target, so the write proof resolves the link boundary first
// (rel-1-0-10:GAP-2227, GAP-2237). Every other destination is cleaned as
// before, so readers that match it against a registered file (the hook
// config guard) see the file it names: keeping a plain dot-dot raw lost the
// tamper finding of a copy into a hook config through x/.. (GAP-2274). A
// dot-dot that steps out of a link, one the command makes (made) or one on
// disk, also stays raw: the kernel applies it from the link target, which a
// clean erases (rel-1-0-10:GAP-2287).
func copyDestinationPath(name, cwd string, made madeLinks) string {
	if placed := OperandPath(name, cwd); throughProcessLink(placed) || made.linkBeforeStep(placed) {
		return placed
	}
	if !filepath.IsAbs(name) {
		name = filepath.Join(cwd, name)
	}
	return filepath.Clean(name)
}

// CopyDestination returns a statically understood cp destination.
func CopyDestination(argv []string, cwd string) string {
	args, ok := copyProgramArgs(argv)
	if !ok || len(args) == 0 {
		return ""
	}
	return cpDestination(args, makeStatic(len(args)), cwd)
}

// CopyDestinationOperand returns the destination word of a statically
// understood cp call, as written: a path fact with that value is the write
// of the call own destination in whatever directory the call runs.
func CopyDestinationOperand(argv []string) string {
	args, ok := copyProgramArgs(argv)
	if !ok || len(args) == 0 {
		return ""
	}
	parsed := cpOperands(args, makeStatic(len(args)))
	if !parsed.ok {
		return ""
	}
	return parsed.destination
}

// IsCopyProgram identifies a copy call, including a multicall applet.
func IsCopyProgram(argv []string) bool {
	_, ok := copyProgramArgs(argv)
	return ok
}

func copyProgramArgs(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	program := programBase(argv[0])
	for depth := 0; slices.Contains(multicallPrograms, program); depth++ {
		if depth >= 4 || len(argv) < 2 {
			return nil, false
		}
		argv = argv[1:]
		program = programBase(argv[0])
	}
	return argv[1:], slices.Contains(copyPrograms, program)
}

func cpDiskSymlink(args []string, static []bool, cwd, home string, facts map[string]string, record bool) bool {
	parsed := cpOperands(args, static)
	if !parsed.ok {
		return true
	}
	for _, source := range parsed.sources {
		if diskSourceMayLink(source, cwd, home, facts, record, pathLstat) {
			return true
		}
	}
	return false
}

// archiveCopiesDiskSymlink reports an archive or rsync call whose sources
// may hold a link. stackSources are sources the walk expanded from a
// directory-stack word: local directories (withDirectoryStackOperands).
func archiveCopiesDiskSymlink(program string, args []string, static []bool, cwd, home string, facts map[string]string, record bool, stackSources []string) bool {
	operands := make([]string, 0, len(args))
	for i, arg := range args {
		if !static[i] || strings.HasPrefix(arg, "-") {
			continue
		}
		operands = append(operands, arg)
	}
	if len(operands) < 2 {
		// cpio/pax can take source names from stdin. A later write into the
		// destination must not assume those names were regular files.
		return true
	}
	for _, source := range operands[:len(operands)-1] {
		if program == "rsync" && !strings.HasPrefix(source, "/") &&
			!strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") &&
			strings.Contains(source, ":") && !slices.Contains(stackSources, source) {
			// A remote source cannot be inspected by the hook client. It can
			// materialize a link at any name in the destination tree.
			return true
		}
		if diskSourceMayLink(source, cwd, home, facts, record, pathLstat) {
			return true
		}
	}
	return false
}

func diskSourceMayLink(source, cwd, home string, facts map[string]string, record bool, lstat func(string) (os.FileInfo, error)) bool {
	if strings.Contains(source, directoryStackOperand) {
		// A directory-stack tilde names a directory the walk does not
		// place, so a link there is unknown.
		return true
	}
	path := OperandPath(source, cwd)
	key := SourceLinkFactPrefix + path
	if !record && facts != nil {
		if fact, ok := facts[key]; ok {
			return fact != "0"
		}
	}
	info, err := lstat(path)
	if err == nil {
		linked := info.Mode()&os.ModeSymlink != 0 || info.IsDir() && treeHasSymlink(path)
		if record {
			if linked {
				facts[key] = "1"
			} else {
				facts[key] = "0"
			}
		}
		return linked
	}
	if record {
		if NotExist(err) {
			facts[key] = "0"
			return false
		}
		facts[key] = "?"
		return true
	}
	// An older hook has no fact. ProtectHome and PrivateTmp turn even an
	// existing source into ENOENT for the gateway, but they hide the whole
	// home or temporary tree: a source missing from a directory the gateway
	// can see is missing, so cd build; cp -r ../src out read where the shell
	// stood when the cd fails is a plain copy (GAP-2574 checker R01).
	if NotExist(err) && visibleSourceDirectory(filepath.Dir(path), lstat) {
		return false
	}
	return runtime.GOOS == "linux" &&
		((home != "" && (path == home || strings.HasPrefix(path, home+string(filepath.Separator)))) ||
			path == "/home" || strings.HasPrefix(path, "/home/") ||
			path == "/tmp" || strings.HasPrefix(path, "/tmp/") ||
			path == "/var/tmp" || strings.HasPrefix(path, "/var/tmp/"))
}

// visibleSourceDirectory reports a directory the gateway sees on disk that
// ProtectHome or PrivateTmp would not leave in place: not the root of the
// home or temporary trees they replace (/home, /tmp, /var/tmp, /root).
func visibleSourceDirectory(dir string, lstat func(string) (os.FileInfo, error)) bool {
	switch filepath.Clean(dir) {
	case "/", "/home", "/tmp", "/var/tmp", "/root", "/run/user":
		return false
	}
	info, err := lstat(dir)
	return err == nil && info.IsDir()
}

// treeHasSymlink reports a link inside a directory a recursive copy keeps.
// A tree that cannot be read or is larger than the bound counts as one.
func treeHasSymlink(root string) bool {
	seen, found := 0, false
	err := pathWalkDir(root, func(_ string, entry fs.DirEntry, err error) error {
		seen++
		if err != nil || seen > 4096 || entry.Type()&fs.ModeSymlink != 0 {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found || err != nil
}

// rsyncDirectoryDestination proves that the destination is a local
// directory entry. A link copied from the source can occupy a child name,
// but cannot replace the directory entry named by a trailing-slash target.
func rsyncDirectoryDestination(program string, args []string, static []bool) bool {
	last := len(args) - 1
	return program == "rsync" && last >= 0 && staticAt(static, last) &&
		filepath.IsAbs(args[last]) && strings.HasSuffix(args[last], "/")
}

// archiveDestination is the directory an archive call writes in, or "" when
// it can write anywhere.
func archiveDestination(program string, args []string, static []bool, cwd string) string {
	if program != "rsync" && !archiveCopiesLinks(program, args, static) && archiveNamesEscape(program, args, static) {
		return ""
	}
	destination := cwd
	if strings.HasSuffix(program, "tar") {
		var ok bool
		destination, ok = tarDestination(args, static, cwd)
		if !ok {
			return ""
		}
	} else if program == "rsync" || program == "ditto" ||
		(program == "pax" || program == "cpio" || program == "bsdcpio") && archiveCopiesLinks(program, args, static) {
		return archiveCopyDestination(args, static, cwd)
	} else if program == "unzip" || program == "cpio" || program == "bsdcpio" || strings.HasPrefix(program, "7z") {
		for i, arg := range args {
			option := ""
			switch {
			case program == "unzip" && arg == "-d":
				option = "-d"
			case (program == "cpio" || program == "bsdcpio") && (arg == "-D" || arg == "--directory"):
				option = arg
			case strings.HasPrefix(program, "7z") && arg == "-o":
				option = "-o"
			}
			if option != "" && i+1 < len(args) {
				if !static[i+1] {
					return ""
				}
				destination = args[i+1]
			} else if program == "unzip" && strings.HasPrefix(arg, "-d") && len(arg) > 2 {
				if !static[i] {
					return ""
				}
				destination = arg[2:]
			} else if strings.HasPrefix(program, "7z") && strings.HasPrefix(arg, "-o") && len(arg) > 2 {
				destination = arg[2:]
			}
		}
	}
	if !filepath.IsAbs(destination) {
		destination = filepath.Join(cwd, destination)
	}
	return filepath.Clean(destination)
}

// tarLongOptions are the tar long options tarDestination scopes. An
// abbreviation must name exactly one of them; any other option, such as one
// that runs a program (--to-command, --use-compress-program,
// --checkpoint-action, --info-script), writes another file (--index-file,
// --listed-incremental), renames members (--transform) or keeps existing
// links (--keep-directory-symlink), is an unknown destination (GAP-2445).
var tarLongOptions = append([]string{
	"directory", "dir", "cd", "one-top-level", "file", "strip-components", "exclude",
	"exclude-from", "files-from", "warning", "owner", "group", "mode", "mtime",
	"blocking-factor", "record-size", "format", "label", "newer", "after-date",
	"newer-mtime", "exclude-tag", "exclude-tag-all", "exclude-tag-under",
	"totals", "occurrence", "checkpoint",
}, tarLongFlags...)

// tarLongFlags are tar long options without a value that do not move the
// extraction destination.
var tarLongFlags = []string{
	"zstd", "absolute-names", "get", "extract", "list", "create",
	"overwrite", "overwrite-dir", "no-overwrite-dir", "keep-old-files", "skip-old-files",
	"keep-newer-files", "unlink-first", "recursive-unlink", "no-same-owner", "same-owner",
	"no-same-permissions", "same-permissions", "preserve-permissions", "numeric-owner",
	"touch", "verbose", "gzip", "gunzip", "ungzip", "bzip2", "xz", "lzip", "lzma", "lzop",
	"auto-compress", "no-auto-compress", "wildcards", "no-wildcards", "wildcards-match-slash",
	"no-wildcards-match-slash", "anchored", "no-anchored", "ignore-case", "no-ignore-case",
	"ignore-zeros", "ignore-failed-read", "sparse", "show-transformed-names",
	"delay-directory-restore", "no-delay-directory-restore", "no-recursion", "recursion",
	"null", "no-null", "unquote", "no-unquote", "full-time", "utc", "exclude-vcs",
	"exclude-vcs-ignores", "exclude-backups", "exclude-caches", "exclude-caches-all",
	"exclude-caches-under", "check-links", "read-full-records", "verify", "same-order",
	"preserve-order", "seek", "no-seek", "force-local", "xattrs", "no-xattrs", "acls",
	"no-acls", "selinux", "no-selinux",
}

// tarDestination reads destination-bearing tar options in short clusters,
// old-style option words, and unique long-option abbreviations. Ambiguity
// leaves the archive scope global.
func tarDestination(args []string, static []bool, cwd string) (string, bool) {
	destination, _, _, ok := tarScan(args, static, cwd)
	return destination, ok
}

// tarScan is tarDestination with the member operands and whether the call
// extracts (an x in an option cluster, --extract or --get).
func tarScan(args []string, static []bool, cwd string) (string, []string, bool, bool) {
	var members []string
	extract := false
	destination := cwd
	changed := false
	consume := func(value string) bool {
		if value == "" || changed {
			return false
		}
		destination, changed = value, true
		return true
	}
	options := true
	for i := 0; i < len(args); i++ {
		if !static[i] {
			return "", nil, false, false
		}
		arg := args[i]
		if arg == "--" {
			options = false
			continue
		}
		if !options {
			members = append(members, arg)
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, value, joined := strings.Cut(arg[2:], "=")
			option, unique := longOption(name, tarLongOptions)
			if !unique {
				return "", nil, false, false
			}
			if option == "extract" || option == "get" {
				extract = true
			}
			switch option {
			case "directory", "dir", "cd":
				if !joined {
					i++
					if i >= len(args) || !static[i] {
						return "", nil, false, false
					}
					value = args[i]
				}
				if !consume(value) {
					return "", nil, false, false
				}
			case "one-top-level":
				if joined && !consume(value) {
					return "", nil, false, false
				}
			case "file", "strip-components", "exclude", "exclude-from", "files-from", "warning",
				"owner", "group", "mode", "mtime", "blocking-factor", "record-size", "format", "label",
				"newer", "after-date", "newer-mtime", "exclude-tag", "exclude-tag-all", "exclude-tag-under":
				if !joined {
					i++
					if i >= len(args) || !static[i] || args[i] == "" {
						return "", nil, false, false
					}
				}
			case "totals", "occurrence", "checkpoint":
				// An optional value is only ever joined (--totals=SIGNAL).
			default:
				if !slices.Contains(tarLongFlags, option) {
					// A future or unknown destination option cannot be scoped safely.
					return "", nil, false, false
				}
				if joined {
					return "", nil, false, false
				}
			}
			continue
		}
		oldStyle := i == 0 && !strings.HasPrefix(arg, "-")
		if !oldStyle && !strings.HasPrefix(arg, "-") {
			members = append(members, arg)
			continue
		}
		cluster := strings.TrimPrefix(arg, "-")
		for j := 0; j < len(cluster); j++ {
			switch cluster[j] {
			case 'C':
				value := cluster[j+1:]
				if oldStyle || value == "" {
					i++
					if i >= len(args) || !static[i] {
						return "", nil, false, false
					}
					value = args[i]
				}
				if !consume(value) {
					return "", nil, false, false
				}
				if !oldStyle {
					j = len(cluster)
				}
			case 'f', 'T', 'X', 'b', 'N', 'V', 'H', 'K', 'L':
				// The archive, a member list or exclude file, the blocking
				// factor, a date, a label, a format, a starting member or a tape
				// length: one value, never the destination.
				if oldStyle || j+1 == len(cluster) {
					i++
					if i >= len(args) || !static[i] {
						return "", nil, false, false
					}
				}
				if !oldStyle {
					j = len(cluster)
				}
			case 'x':
				extract = true
			case 'a', 'z', 'j', 'J', 'v', 'O', 't', 'c', 'P', 'p', 'h', 'k', 'm', 'w', 'U',
				'o', 'S', 'B', 'l', 'r', 'u', 'i', 'n':
			default:
				// Unknown short options may consume a path. -W is GNU --verify,
				// but bsdtar (macOS /usr/bin/tar, Windows tar.exe) reads
				// -W NAME=VALUE as --NAME=VALUE, so -W directory=DIR moves the
				// destination (GAP-2445).
				return "", nil, false, false
			}
		}
	}
	return destination, members, extract, true
}

// cmdMklinkPattern is the one mklink call of a static cmd /c body: an
// optional /H, /D or /J, then the link and the target, with no cmd
// metacharacter, quote or variable.
var cmdMklinkPattern = regexp.MustCompile(`(?i)^\s*mklink(?:\.exe)?\s+(?:(/[hdj])\s+)?([^\s&|<>^%!()"]+)\s+([^\s&|<>^%!()"]+)\s*$`)

// cmdMklinkArgs reads cmd /c "mklink [/H|/D|/J] LINK TARGET" (Git Bash
// passes //c) as the ln arguments that make the same link: a hard link for
// /H, a symbolic link otherwise (a junction is a link to a directory).
// ok is false for any other call, which keeps the opaque reading.
func cmdMklinkArgs(words []string, static []bool) (args []string, ok bool) {
	if len(words) < 3 || slices.Contains(static[:len(words)], false) {
		return nil, false
	}
	program := strings.ToLower(programBase(strings.ReplaceAll(words[0], `\`, "/")))
	if program != "cmd" && program != "cmd.exe" {
		return nil, false
	}
	if option := strings.ToLower(words[1]); option != "/c" && option != "//c" {
		return nil, false
	}
	match := cmdMklinkPattern.FindStringSubmatch(strings.Join(words[2:], " "))
	if match == nil {
		return nil, false
	}
	link := filepath.FromSlash(strings.ReplaceAll(match[2], `\`, "/"))
	target := filepath.FromSlash(strings.ReplaceAll(match[3], `\`, "/"))
	if strings.HasPrefix(link, "-") || strings.HasPrefix(target, "-") {
		return nil, false
	}
	if strings.EqualFold(match[1], "/h") {
		return []string{target, link}, true
	}
	return []string{"-s", target, link}, true
}

// cmdMklinkDriveRelative places a drive-relative mklink target (C:dir, as
// Git Bash leaves C:\dir after an unquoted backslash) for a junction or a
// hard link, which mklink resolves when it makes the link: from the working
// directory when it is on that drive (rel-1-0-6:GAP-0284). Any other
// drive-relative target (another drive, whose current directory is not
// known, or a symbolic link, which keeps the text) is not read.
func cmdMklinkDriveRelative(words, args []string, cwd string) ([]string, bool) {
	if runtime.GOOS != "windows" || len(args) < 2 {
		return args, true
	}
	target := args[len(args)-2]
	volume := filepath.VolumeName(target)
	if len(volume) != 2 || len(target) > 2 && os.IsPathSeparator(target[2]) {
		return args, true
	}
	match := cmdMklinkPattern.FindStringSubmatch(strings.Join(words[2:], " "))
	if match == nil || !strings.EqualFold(match[1], "/j") && !strings.EqualFold(match[1], "/h") ||
		!strings.EqualFold(volume, filepath.VolumeName(cwd)) {
		return nil, false
	}
	placed := slices.Clone(args)
	placed[len(placed)-2] = filepath.Join(cwd, target[2:])
	return placed, true
}

// maskCmdMklinkCalls blanks the cmd /c mklink calls that cmdMklinkArgs
// reads, so the opaque link text scan sees only the others.
func maskCmdMklinkCalls(file *syntax.File, command, home string) string {
	if !strings.Contains(textlower.Lower(command), "mklink") {
		return command
	}
	masked := []byte(command)
	syntax.Walk(file, func(node syntax.Node) bool {
		call, isCall := node.(*syntax.CallExpr)
		if !isCall || len(call.Args) == 0 {
			return true
		}
		words := make([]string, len(call.Args))
		static := make([]bool, len(call.Args))
		for i, arg := range call.Args {
			words[i], static[i] = StaticWord(arg, home)
		}
		start, end := int(call.Pos().Offset()), int(call.End().Offset())
		if _, ok := cmdMklinkArgs(words, static); !ok {
			// A literal shell body (bash -lc 'cmd //c "mklink /J L E"; ...')
			// is read as its own command (commandLinks, GAP-2526): when its
			// only link text is mklink calls cmdMklinkArgs reads, the body
			// word is no opaque link text either (rel-1-0-4:GAP-2534).
			body := literalShellBody(programBase(words[0]), words, static)
			if body == "" || !strings.Contains(strings.ToLower(body), "mklink") {
				return true
			}
			inner, parsed := parseShell(body)
			if !parsed || opaqueLink.MatchString(maskCmdMklinkCalls(inner, body, home)) {
				return true
			}
			last := call.Args[len(call.Args)-1]
			start, end = int(last.Pos().Offset()), int(last.End().Offset())
		}
		for i := start; i < end && i < len(masked); i++ {
			masked[i] = " "[0]
		}
		return true
	})
	return string(masked)
}

// opaqueProgram is a Windows program that creates links from operands this
// package does not read.
func opaqueProgram(program string) bool {
	switch program {
	case "mklink", "fsutil", "new-item":
		return true
	}
	return false
}

// archiveNamesEscape reports an extraction whose member names can leave the
// destination: cpio and pax keep absolute and parent names by default, as do
// tar -P, unzip -: and 7z -spf; an option supplied at runtime may be one.
func archiveNamesEscape(program string, args []string, static []bool) bool {
	if program == "cpio" || program == "bsdcpio" || program == "pax" {
		return true
	}
	tar := strings.HasSuffix(program, "tar")
	for i, arg := range args {
		if !static[i] {
			return true
		}
		if arg == "--" {
			return false
		}
		short := strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--")
		switch {
		case tar && (arg == "--absolute-names" || short && strings.ContainsRune(arg, 'P') ||
			i == 0 && !strings.HasPrefix(arg, "-") && strings.ContainsRune(arg, 'P')),
			program == "unzip" && short && strings.ContainsRune(arg, ':'),
			strings.HasPrefix(program, "7z") && strings.HasPrefix(arg, "-spf"):
			return true
		}
	}
	return false
}

func copyPreservesLinks(args []string, static []bool) bool {
	return cpOperands(args, static).preserves
}

// staticAt reports that argument i of an argv's static flags is in range
// and static. The archive readers below read options by position; a word
// past the end is not static, so a short argv is read as plain words and
// never indexes out of range (gas-ux-r1 GAP-0055).
func staticAt(static []bool, i int) bool {
	return i >= 0 && i < len(static) && static[i]
}

func archiveCopiesLinks(program string, args []string, static []bool) bool {
	if program == "rsync" {
		for i, arg := range args {
			if staticAt(static, i) && (arg == "--links" || arg == "--archive" ||
				strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsAny(arg[1:], "al")) {
				return true
			}
		}
	}
	if program == "cpio" || program == "bsdcpio" || program == "pax" {
		for i, arg := range args {
			if staticAt(static, i) && strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") &&
				(program == "pax" && strings.ContainsRune(arg, 'w') || strings.ContainsRune(arg, 'p')) {
				return true
			}
		}
	}
	return false
}

// archiveRuntimeOption reports an archive or sync argument that is not
// static and may expand to an option at run time, which may select
// extraction. A pathname pattern of plain text whose first character is
// plain too (04-*.raw) expands only to names that start with that
// character, never to an option word, so it is an operand like the names
// it matches: tar -czf out.tgz 04-*.raw writes one archive and makes no
// link (rel-1-0-10:GAP-0839). The first argument keeps the runtime reading,
// as tar, jar and 7z read a dashless first word as options or a command.
func archiveRuntimeOption(args []*syntax.Word, static []bool) bool {
	for i := range static {
		if !static[i] && (i == 0 || i >= len(args) || !plainPatternOperand(args[i])) {
			return true
		}
	}
	return false
}

// plainPatternOperand reports an unquoted pathname pattern of plain text and
// pattern characters whose first character is plain text (not a dash, a
// pattern, a brace, a tilde or an escape): every name it expands to starts
// with that character, and each name is one word.
func plainPatternOperand(word *syntax.Word) bool {
	if word == nil || len(word.Parts) != 1 {
		return false
	}
	lit, ok := word.Parts[0].(*syntax.Lit)
	if !ok || lit.Value == "" || strings.ContainsRune("-*?[]{}~\\", rune(lit.Value[0])) ||
		strings.ContainsAny(lit.Value, "{}\\~$`'\"()!@+=") {
		return false
	}
	return strings.ContainsAny(lit.Value, "*?[")
}

// archiveMayLink reports an archive or sync call that can create links.
func archiveMayLink(program string, args []string, static []bool) bool {
	if program == "jar" {
		for i, arg := range args {
			if staticAt(static, i) && (arg == "--extract" || arg == "-x" ||
				len(arg) > 0 && len(strings.TrimLeft(arg, "-")) > 0 &&
					strings.HasPrefix(strings.TrimLeft(arg, "-"), "x")) {
				return true
			}
		}
		return false
	}
	if program == "ditto" {
		for i, arg := range args {
			if staticAt(static, i) && (arg == "-x" || arg == "--extract") {
				return true
			}
		}
		return false
	}
	tar := strings.HasSuffix(program, "tar")
	cpio := program == "cpio" || program == "bsdcpio"
	pax := program == "pax"
	if program == "unzip" || strings.HasPrefix(program, "7z") {
		// Listing and test modes do not extract. 7z needs an x or e command.
		if program == "unzip" {
			// A bare unzip prints its usage (gas-ux-r1 GAP-0055). -v prints
			// the version without an archive, or lists one archive
			// verbosely. None of these forms extracts (GAP-0395).
			if len(args) == 0 {
				return false
			}
			if staticAt(static, 0) && args[0] == "-v" &&
				(len(args) == 1 || len(args) == 2 && staticAt(static, 1) && args[1] != "" && !strings.HasPrefix(args[1], "-")) {
				return false
			}
			for i, arg := range args {
				if staticAt(static, i) && (arg == "-l" || arg == "-t" || arg == "-Z") {
					return false
				}
			}
			return true
		}
		for i, arg := range args {
			if staticAt(static, i) && (arg == "x" || arg == "e") {
				return true
			}
		}
		return false
	}
	for i, arg := range args {
		if !staticAt(static, i) {
			continue
		}
		if arg == "--" {
			return false
		}
		if long, ok := strings.CutPrefix(arg, "--"); ok {
			name, _, _ := strings.Cut(long, "=")
			switch {
			case program == "rsync" && (name == "link-dest" || name == "hard-links"),
				cpio && (name == "link" || name == "extract"),
				tar && (name == "get" || len(name) >= 3 && strings.HasPrefix("extract", name)):
				return true
			}
			continue
		}
		cluster, option := strings.CutPrefix(arg, "-")
		switch {
		case !option:
			if i == 0 && tar && tarExtracts(arg) {
				return true
			}
		case program == "rsync" && strings.ContainsRune(cluster, 'H'),
			cpio && strings.ContainsAny(cluster, "il"),
			pax && strings.ContainsAny(cluster, "rl"),
			tar && tarExtracts(cluster):
			return true
		}
	}
	return false
}

// tarExtracts reports x in a tar option cluster, before an option that takes
// the rest of the word as its value.
func tarExtracts(cluster string) bool {
	for _, c := range cluster {
		switch {
		case c == 'x':
			return true
		case strings.ContainsRune("fCTXbIKNgVHFL", c):
			return false
		}
	}
	return false
}

func makeStatic(n int) []bool {
	static := make([]bool, n)
	for i := range static {
		static[i] = true
	}
	return static
}

// wrappedMayLink reads the words of a wrapper's text from the first ln, cp,
// or archive program on as that program's arguments and reports one that can
// link files; for cp a word with a parameter or a substitution counts as a
// link option. copyWord reports that a cp program word was found.
func wrappedMayLink(text string) (mayLink, copyWord bool) {
	words := strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`;&|(){}<>=", r)
	})
	for i, word := range words {
		program, rest := programBase(word), words[i+1:]
		switch {
		case slices.Contains(linkPrograms, program):
			return true, copyWord
		case slices.Contains(copyPrograms, program):
			for _, arg := range rest {
				if strings.ContainsAny(arg, "$`") || copyLinkOption.MatchString(arg) {
					return true, true
				}
			}
			copyWord = true
		case slices.Contains(archivePrograms, program) && archiveMayLink(program, rest, makeStatic(len(rest))):
			return true, copyWord
		}
	}
	return false, copyWord
}

// programBase is a program's lowercased basename without ".exe".
func programBase(word string) string {
	if index := strings.LastIndexAny(word, `/\`); index >= 0 {
		word = word[index+1:]
	}
	word = strings.TrimSuffix(strings.ToLower(word), ".exe")
	// A versioned perl binary (perl5.38, perl5.38.2) is perl to every
	// reader (GAP-1097).
	if len(word) > len("perl") && strings.HasPrefix(word, "perl") && strings.Trim(word[len("perl"):], "0123456789.") == "" {
		return "perl"
	}
	return word
}

// Long options of ln and cp that matter here, and the flags that share their
// prefixes; GNU accepts any unambiguous abbreviation.
var (
	lnLongOptions = []string{"symbolic", "relative", "no-target-directory", "target-directory", "suffix",
		"force", "no-dereference", "backup", "interactive", "logical", "physical", "verbose", "directory",
		"help", "version"}
	cpLongOptions = []string{"link", "symbolic-link", "no-target-directory", "target-directory", "suffix",
		"sparse", "no-preserve", "archive", "attributes-only", "backup", "copy-contents", "debug",
		"dereference", "force", "interactive", "keep-directory-symlink", "no-clobber", "no-dereference",
		"preserve", "parents", "recursive", "reflink", "remove-destination", "strip-trailing-slashes",
		"update", "verbose", "one-file-system", "context", "help", "version"}
	installLongOptions = []string{"backup", "compare", "directory", "group", "mode", "owner", "preserve-timestamps",
		"strip", "strip-program", "suffix", "target-directory", "no-target-directory", "verbose",
		"preserve-context", "context", "debug", "help", "version"}
	optionsWithValue = []string{"target-directory", "suffix"}
)

// longOption expands an abbreviated long option. ok is false when it is
// ambiguous; an unknown option is a flag.
func longOption(name string, options []string) (string, bool) {
	if slices.Contains(options, name) {
		return name, true
	}
	match := ""
	for _, option := range options {
		if strings.HasPrefix(option, name) {
			if match != "" {
				return "", false
			}
			match = option
		}
	}
	return match, true
}

// ExpandLongOption spells a GNU long option name (without the leading --) in
// full: any unambiguous prefix of one of options is that option. It returns
// "" for a name that is unknown or ambiguous.
func ExpandLongOption(name string, options []string) string {
	if option, ok := longOption(name, options); ok {
		return option
	}
	return ""
}

// add records the links that one ln, link or cp call creates. It returns
// false when its options or operands are not understood.
func (l *shellLinks) add(program string, args []string, cwd string) bool {
	if program == "link" || program == "glink" {
		if len(args) != 2 || strings.HasPrefix(args[0], "-") {
			return false
		}
		l.record(args[0], args[1], false, false, cwd)
		return true
	}
	if slices.Contains(copyPrograms, program) {
		parsed := cpOperands(args, makeStatic(len(args)))
		if !parsed.ok || parsed.hard && parsed.symbolic {
			return false
		}
		if !parsed.hard && !parsed.symbolic {
			return true
		}
		dir := ""
		dest := parsed.destination
		if parsed.targetDir || len(parsed.sources) > 1 || !parsed.noTargetDir {
			dir = dest
		}
		literal := parsed.symbolic
		for _, source := range parsed.sources {
			if len(parsed.sources) == 1 && !parsed.targetDir {
				l.record(source, dest, literal, literal, cwd)
			}
			if dir != "" {
				l.record(source, filepath.Join(dir, filepath.Base(filepath.Clean(source))), literal, literal, cwd)
			}
		}
		return true
	}
	symbolic, relative, noTargetDir := false, false, false
	var targetDir string
	var operands []string
	optionsEnd := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if optionsEnd || arg == "-" || !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
			continue
		}
		if arg == "--" {
			optionsEnd = true
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, value, hasValue := strings.Cut(arg[2:], "=")
			option, ok := longOption(name, lnLongOptions)
			if !ok {
				return false
			}
			if slices.Contains(optionsWithValue, option) && !hasValue {
				if i++; i >= len(args) {
					return false
				}
				value = args[i]
			}
			switch option {
			case "symbolic":
				symbolic = true
			case "relative":
				relative = true
			case "no-target-directory":
				noTargetDir = true
			case "target-directory":
				targetDir = value
			}
			continue
		}
		for j := 1; j < len(arg); j++ {
			switch c := arg[j]; c {
			case 's':
				symbolic = true
			case 'r':
				relative = true
			case 'T':
				noTargetDir = true
			case 't', 'S':
				value := arg[j+1:]
				if value == "" {
					if i++; i >= len(args) {
						return false
					}
					value = args[i]
				}
				if c == 't' {
					targetDir = value
				}
				j = len(arg)
			}
		}
	}
	sources, dest, dir := operands, "", targetDir
	switch {
	case targetDir != "":
	case len(operands) == 1:
		dir = cwd
		l.relative = true
	case len(operands) == 2:
		sources, dest = operands[:1], operands[1]
		if !noTargetDir {
			// The name is a directory when it exists as one.
			dir = dest
		}
	case len(operands) > 2:
		sources, dir = operands[:len(operands)-1], operands[len(operands)-1]
	}
	// A symbolic link stores its target as written, relative to the link's
	// directory; ln -r and a hard link name the source file.
	literal := symbolic && !relative
	for _, source := range sources {
		if dest != "" {
			l.record(source, dest, literal, symbolic, cwd)
		}
		if dir != "" && lnEntryName(source) {
			l.record(source, filepath.Join(dir, filepath.Base(filepath.Clean(source))), literal, symbolic, cwd)
		}
	}
	return true
}

// lnEntryName reports a source whose last component can name a new entry in
// a target directory. ln names the link after the source's last component as
// written; for ., .. or / that entry is the directory itself or its parent,
// which always exists, so ln refuses and makes no link there. Reading it as a
// link at dir/.. made ln -s ../.. sub/l alias sub itself (GAP-0329).
func lnEntryName(source string) bool {
	trimmed := strings.TrimRight(source, "/")
	last := trimmed[strings.LastIndexByte(trimmed, '/')+1:]
	return last != "" && last != "." && last != ".."
}

// record adds the alias that a link at name to source creates, under the
// literal name and the name with its directory's existing links resolved.
//
// symbolic marks a symbolic link, whose relative target moves with it.
func (l *shellLinks) record(source, name string, literal, symbolic bool, cwd string) {
	if source == "" || name == "" {
		return
	}
	if runtime.GOOS == "windows" {
		// Git Bash names a drive by its MSYS mount (/c/x): the link is at,
		// and to, that drive path. Read as a relative word, ln -s /c/x/y L
		// inside bash -c reached nothing (rel-1-0-6:GAP-0213).
		source, name = actionMSYSDrivePath(source), actionMSYSDrivePath(name)
	}
	l.relative = l.relative || !filepath.IsAbs(source) || !filepath.IsAbs(name)
	name = absolutePath(name, cwd)
	target := source
	if !filepath.IsAbs(target) {
		base := cwd
		if literal {
			base = filepath.Dir(name)
		}
		target = base + string(filepath.Separator) + target
	}
	text := ""
	switch {
	case symbolic && literal && !filepath.IsAbs(source):
		text = source
	case symbolic && !literal:
		// ln -r stores the target relative to the link directory; a path
		// it cannot relate keeps a .. step, so a moved link stays opaque.
		text = ".."
		if relative, err := filepath.Rel(filepath.Dir(name), filepath.Clean(target)); err == nil {
			text = relative
		}
	}
	if !linkPointsIntoItself(name, target) {
		l.aliases = append(l.aliases, linkAlias{name: name, target: target, text: text})
	}
	if dir, ok := resolveWritePath(filepath.Dir(name), 0); ok {
		if resolved := filepath.Join(dir, filepath.Base(name)); resolved != name && !linkPointsIntoItself(resolved, target) {
			l.aliases = append(l.aliases, linkAlias{name: resolved, target: target, text: text})
		}
	}
}

func absolutePath(path, cwd string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(cwd, path)
	}
	return filepath.Clean(path)
}

// maxLinkAliasSteps bounds the names one write operand is followed through.
const maxLinkAliasSteps = 256

// resolve maps an absolute write operand to its target as resolveWritePath
// and protectedFiles.target do, and also through the links the command
// creates: when a name the operand may denote, itself or under a linked
// directory, reaches a protected file, that file is the target. ok is false
// when one of those names cannot be resolved.
func (l shellLinks) resolve(path string, protected protectedFiles) (string, bool) {
	return l.resolveUntil(path, protected, protected.has)
}

// stateTarget is the name in home's DefenseClaw state tree that the
// directory path reaches through the command's links and the disk links
// below their targets (ln -s /dev/shm/x e; echo z > e/y/config.yaml with
// /dev/shm/x/y -> ~/.defenseclaw). A managed gateway cannot read such a
// directory, so the target map describes the state file (GAP-2534).
func (l shellLinks) stateTarget(path, home string, protected protectedFiles) (string, bool) {
	if len(l.aliases) == 0 || home == "" {
		return "", false
	}
	state := filepath.Join(home, ".defenseclaw")
	inState := func(name string) bool {
		_, under := cutPathPrefix(name, state)
		return under
	}
	resolved, ok := l.resolveUntil(path, protected, func(name string) bool {
		return protected.has(name) || inState(name)
	})
	return resolved, ok && inState(resolved)
}

// stateReach is the name in the DefenseClaw state tree of home that a
// write of path reaches through the links of the command and the disk
// links, the final name followed too.
func (l shellLinks) stateReach(path, home string, protected protectedFiles) (string, bool) {
	if target, ok := l.stateTarget(path, home, protected); ok {
		return target, true
	}
	resolved, ok := resolveWritePath(path, 0)
	if !ok || home == "" {
		return "", false
	}
	state := filepath.Join(home, ".defenseclaw")
	if _, under := cutPathPrefix(resolved, state); under {
		return resolved, true
	}
	// The walk spells the target from the volume it is on; the state tree is
	// that spelling too when its own walk differs from the home spelling (a
	// home on a substituted or mounted drive). The state name is returned.
	root, ok := resolveWritePath(state, 0)
	if !ok || root == state {
		return "", false
	}
	rest, under := cutPathPrefix(resolved, root)
	if !under {
		return "", false
	}
	return filepath.Join(state, rest), true
}

// stateEntry is the name in the DefenseClaw state tree of home that a
// delete of path removes: its directory followed through the command links
// and the disk links on the way (rm e/y/config.yaml after ln -s /dev/shm/x
// e, with /dev/shm/x/y -> ~/.defenseclaw), its final name kept. ok is false
// when the entry is not in the state tree or is path itself.
func (l shellLinks) stateEntry(path, home string, protected protectedFiles) (string, bool) {
	if home == "" {
		return "", false
	}
	state := filepath.Join(home, ".defenseclaw")
	dir := filepath.Dir(path)
	parent, ok := "", false
	if len(l.aliases) > 0 {
		parent, ok = l.stateTarget(dir, home, protected)
	}
	if !ok {
		parent, ok = ResolveWriteTarget(dir)
	}
	if !ok {
		return "", false
	}
	entry := filepath.Join(parent, filepath.Base(path))
	if _, under := cutPathPrefix(entry, state); !under || entry == path {
		return "", false
	}
	return entry, true
}

// resolveUntil is resolve with the stop test: the walk returns the first
// name through the links that stop accepts.
func (l shellLinks) resolveUntil(path string, protected protectedFiles, stop func(string) bool) (string, bool) {
	target := func(path string) (string, bool) {
		resolved, ok := resolveWritePath(path, 0)
		if ok {
			resolved, ok = protected.target(resolved)
		}
		return resolved, ok
	}
	resolved, ok := target(path)
	if !ok || len(l.aliases) == 0 || stop(resolved) {
		return resolved, ok
	}
	seen := map[string]bool{path: true}
	queue := []string{path}
	for steps := 0; len(queue) > 0; {
		name := queue[0]
		queue = queue[1:]
		forms := []string{name}
		if dir, ok := resolveWritePath(filepath.Dir(name), 0); ok {
			forms = append(forms, filepath.Join(dir, filepath.Base(name)))
		}
		if full, ok := resolveWritePath(name, 0); ok {
			forms = append(forms, full)
		}
		for _, form := range forms {
			for _, alias := range l.aliases {
				rest, under := cutPathPrefix(form, alias.name)
				if !under {
					continue
				}
				next := alias.target
				if rest != "" {
					next += string(filepath.Separator) + rest
				}
				if seen[next] {
					continue
				}
				seen[next] = true
				if steps++; steps > maxLinkAliasSteps {
					return "", false
				}
				linked, ok := target(next)
				if !ok {
					// A target that climbs out of a directory missing now
					// (cd src && ln -s ../a.txt b before src exists) reads
					// through it as a plain directory (GAP-2550).
					collapsed, plain := l.collapseMissingDirectories(next)
					if !plain {
						return "", false
					}
					if linked, ok = target(collapsed); !ok {
						return "", false
					}
					next = collapsed
				}
				if stop(linked) {
					return linked, true
				}
				queue = append(queue, next)
			}
		}
	}
	return resolved, true
}

// collapseMissingDirectories removes each "name/.." pair of an absolute link
// target whose name is a directory missing when the hook runs. The link the
// command makes lives in that directory, so the directory exists before the
// link does; when no link the command makes names it or a directory above it
// and no link operation of the command is unreadable, it is a plain
// directory and its ".." is the directory above it: cd src && ln -s ../a.txt
// b names <cwd>/a.txt whether src exists yet or not (GAP-2550). Any other
// ".." keeps the physical walk. ok is false when nothing was removed.
func (l shellLinks) collapseMissingDirectories(path string) (string, bool) {
	if !l.known || l.opaque || !filepath.IsAbs(path) {
		return "", false
	}
	volume := filepath.VolumeName(path)
	separator := string(filepath.Separator)
	join := func(parts []string) string {
		return volume + separator + strings.Join(parts, separator)
	}
	var kept []string
	changed := false
	for _, part := range strings.Split(filepath.ToSlash(strings.TrimPrefix(path, volume)), "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if n := len(kept); n > 0 && kept[n-1] != ".." && l.missingPlainDirectory(join(kept)) {
				kept, changed = kept[:n-1], true
				continue
			}
		}
		kept = append(kept, part)
	}
	if !changed {
		return "", false
	}
	return join(kept), true
}

// missingPlainDirectory reports a directory that does not exist when the
// hook runs and that no link the command makes names, itself or through a
// directory above it.
func (l shellLinks) missingPlainDirectory(dir string) bool {
	resolved, ok := resolveWritePath(dir, 0)
	if !ok {
		return false
	}
	if _, err := pathLstat(resolved); !os.IsNotExist(err) {
		return false
	}
	for _, alias := range l.aliases {
		for _, form := range []string{dir, resolved} {
			if _, under := cutPathPrefix(form, alias.name); under {
				return false
			}
		}
	}
	return true
}

// cutPathPrefix returns the rest of path under prefix. Names compare without
// case on macOS and Windows, whose file systems usually ignore it.
func cutPathPrefix(path, prefix string) (string, bool) {
	if len(path) < len(prefix) || !samePathName(path[:len(prefix)], prefix) {
		return "", false
	}
	rest := path[len(prefix):]
	if rest == "" {
		return "", true
	}
	if !os.IsPathSeparator(rest[0]) {
		return "", false
	}
	return rest[1:], true
}

func samePathName(a, b string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// sequentialListCalls returns the calls that are plain top-level statements
// of a ; / && / || list: each runs at most once, after every statement to its
// left has finished and before every statement to its right starts. A
// background, pipeline, loop, function or subshell member is not one.
func sequentialListCalls(file *syntax.File) map[*syntax.CallExpr]bool {
	calls := map[*syntax.CallExpr]bool{}
	var visit func(*syntax.Stmt)
	visit = func(stmt *syntax.Stmt) {
		if stmt == nil || stmt.Background || stmt.Coprocess || stmt.Negated {
			return
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.CallExpr:
			calls[cmd] = true
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.AndStmt || cmd.Op == syntax.OrStmt {
				visit(cmd.X)
				visit(cmd.Y)
			}
		}
	}
	for _, stmt := range file.Stmts {
		visit(stmt)
	}
	return calls
}

// MayNameState reports a command that may name the DefenseClaw state
// folder however the shell spells it: with quotes, escapes or backticks in
// the name (~/.defense”claw), in any case, as a pattern (~/.defense?law)
// or split across variables (d=.defense; e=claw). Over-matching only costs
// the description time, never a verdict (review R2-2 of rel-1-0-2:GAP-0568).
func MayNameState(command string) bool {
	lower := strings.ToLower(strings.NewReplacer("'", "", "\"", "", "\\", "", "`", "").Replace(command))
	return strings.Contains(lower, "defense") || strings.Contains(lower, "claw")
}

// StateNamingStatementsMax bounds the statements kept for an over-budget
// call that may name the state (StateNamingStatements).
const StateNamingStatementsMax = 128

// StateNamingStatements reduces an over-budget POSIX call to the statements
// a state write can come from: those that may name the state
// (MayNameState) and the directory changes that place them, at most
// StateNamingStatementsMax, in their order. Statements proven read-only
// (stateStatementReadOnly) are never kept: a read cannot write the state, so
// a write, redirect, link or delete is never the one dropped for a read
// (review r4 finding 2: /bin/rm, unlink, find -delete and other spellings
// past 130 statements that name the state), and no time goes on judging
// reads (127 state reads kept beside one writer took 3.0-3.2 s on dc-win2,
// review r5 follow-up). The hook client describes only the kept
// statements, so its map names the state targets the gateway proves the
// write from at a bounded cost (describing every statement of a
// 30,000-statement call took 2.5 s, review R2-5 of rel-1-0-2:GAP-0568), and
// the gateway judges the same reduced call for the state write. overflow
// reports that statements not proven read-only were dropped: the reduced
// reading is then not the whole story, and its caller must not treat it as
// one (review r3 finding 3). A call whose naming statements are all proven
// read-only cannot write the state, so nothing is kept (reduced is empty):
// neither the client nor the gateway spends the hook window describing or
// judging 128 reads (a 130-read call took 3.0-3.5 s on dc-win2 when its
// reads filled the bound). A call the POSIX grammar does not split (a
// PowerShell call) is kept whole, and only up to the 64 KiB analysis bound
// (ok false past it).
func StateNamingStatements(command, home string) (reduced string, overflow, ok bool) {
	texts, offsets, ok := actionfacts.ShellStatementTextsWithOffsets(command)
	if !ok {
		return command, false, len(command) <= 64<<10
	}
	shadowed, shadowPositions, topLevelCalls := shellShadowedReadNames(command, home)
	var first []int
	writers := 0
	for i, text := range texts {
		bindings := shadowed
		if topLevelCalls[offsets[i]] == text {
			// A later definition cannot change the meaning of an earlier
			// top-level read. Function bodies are kept conservative because
			// their source position can precede their invocation.
			bindings = make(map[string]bool)
			for name, position := range shadowPositions {
				if position < offsets[i] {
					bindings[name] = true
				}
			}
		}
		fields := strings.Fields(text)
		place := len(fields) > 0 && (fields[0] == "cd" || fields[0] == "pushd" || fields[0] == "popd")
		switch {
		case place:
			first = append(first, i)
		case MayNameState(text) && !stateStatementReadOnlyWithBindings(text, home, bindings):
			first = append(first, i)
			writers++
			// The reduced reading omits the definition that changed this
			// command's binding. Rechecking only the apparent read would
			// make that write disappear, even with one naming statement.
			if len(bindings) > 0 && stateStatementReadOnly(text, home) {
				overflow = true
			}
		}
	}
	if writers == 0 {
		return "", false, true
	}
	if len(first) > StateNamingStatementsMax {
		first, overflow = first[:StateNamingStatementsMax], true
	}
	// A kept statement that calls a function the call defines does its
	// work in a definition the reduced reading may not keep (the body need
	// not name the state: f() { printf c >> "$1"; }; f <state>), so the
	// call is not reducible: it is reported as an overflow
	// (rel-1-0-6:GAP-0414).
	if !overflow {
		if defined := shellWritingFunctionNames(command, home, shadowed); len(defined) > 0 {
			for _, index := range first {
				if fields := strings.Fields(texts[index]); len(fields) > 0 && defined[fields[0]] {
					overflow = true
					break
				}
			}
		}
	}
	kept := make([]string, len(first))
	for i, index := range first {
		kept[i] = texts[index]
	}
	return strings.Join(kept, "; "), overflow, true
}

// shellWritingFunctionNames returns the names of the functions a POSIX
// command defines whose body is not proven read-only
// (stateStatementReadOnly), or nil when there are none (or the command does
// not parse). A helper that only prints, such as log() { echo "$@"; },
// writes nothing whatever it is called with, so a call of it stays
// reducible (rel-1-0-6:GAP-0448, review r6 finding 2).
func shellWritingFunctionNames(command, home string, shadowed map[string]bool) map[string]bool {
	if !strings.Contains(command, ")") && !strings.Contains(command, "function") {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	var names map[string]bool
	syntax.Walk(file, func(node syntax.Node) bool {
		if decl, isDecl := node.(*syntax.FuncDecl); isDecl && decl.Name != nil {
			if decl.Body != nil {
				start, end := int(decl.Body.Pos().Offset()), int(decl.Body.End().Offset())
				if start >= 0 && start < end && end <= len(command) && stateStatementReadOnlyWithBindings(command[start:end], home, shadowed) {
					return true
				}
			}
			if names == nil {
				names = map[string]bool{}
			}
			names[decl.Name.Value] = true
		}
		return true
	})
	return names
}

// shellShadowedReadNames records names whose apparent read command may run
// an in-call function or alias instead. Source positions let a top-level
// read ignore a definition that occurs only after it. A sourced or
// evaluated script can change any binding visible to a later statement.
func shellShadowedReadNames(command, home string) (map[string]bool, map[string]int, map[int]string) {
	if !strings.Contains(command, ")") && !strings.Contains(command, "function") &&
		!strings.Contains(command, "alias") && !strings.Contains(command, "eval") &&
		!strings.Contains(command, "source") && !strings.Contains(command, ". ") {
		return nil, nil, nil
	}
	file, ok := parseShell(command)
	if !ok {
		return map[string]bool{"*": true}, nil, nil
	}
	var shadowed map[string]bool
	positions := make(map[string]int)
	mark := func(name string, position int) {
		if shadowed == nil {
			shadowed = make(map[string]bool)
		}
		shadowed[name] = true
		if old, found := positions[name]; !found || position < old {
			positions[name] = position
		}
	}
	topLevel := make(map[int]string)
	var recordTopLevel func(*syntax.Stmt)
	recordTopLevel = func(stmt *syntax.Stmt) {
		if stmt == nil {
			return
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.CallExpr:
			start, end := int(stmt.Pos().Offset()), int(stmt.End().Offset())
			if start >= 0 && end > start && end <= len(command) {
				text := strings.TrimRight(command[start:end], " \t\r\n;")
				topLevel[start] = text
			}
		case *syntax.BinaryCmd:
			if cmd.Op == syntax.AndStmt || cmd.Op == syntax.OrStmt {
				recordTopLevel(cmd.X)
				recordTopLevel(cmd.Y)
			}
		}
	}
	for _, stmt := range file.Stmts {
		recordTopLevel(stmt)
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.FuncDecl:
			if node.Name != nil {
				mark(node.Name.Value, int(node.Pos().Offset()))
			}
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				break
			}
			program, known := staticProgramWord(node.Args[0], home)
			if !known {
				break
			}
			args := node.Args
			if program == "command" || program == "builtin" {
				index := 1
				if index < len(args) && args[index].Lit() == "-p" {
					index++
				}
				if index < len(args) && args[index].Lit() == "--" {
					index++
				}
				if index >= len(args) || args[index].Lit() == "-v" || args[index].Lit() == "-V" {
					break
				}
				program, known = staticProgramWord(args[index], home)
				if !known {
					mark("*", int(node.Pos().Offset()))
					break
				}
				args = args[index:]
			}
			switch program {
			case "eval", "source", ".":
				mark("*", int(node.Pos().Offset()))
			case "alias":
				for _, arg := range args[1:] {
					value, known := StaticWord(arg, home)
					if !known {
						mark("*", int(node.Pos().Offset()))
						continue
					}
					if name, _, found := strings.Cut(value, "="); found && name != "" {
						mark(name, int(node.Pos().Offset()))
					}
				}
			}
		}
		return true
	})
	return shadowed, positions, topLevel
}

// StateNamingReading is StateNamingStatements for a call read in its own
// dialect. A PowerShell call is never reduced: the POSIX split and
// read-only proof are not its reading (the quoting rules differ), so a
// "no writer" answer could come from another language
// (rel-1-0-6:GAP-0413). It is kept whole and reported as an overflow, so
// the hook client sends only the incomplete header and a gateway behind
// ProtectHome holds the call when it may name the state.
//
// The hold is for a call that may write the state path itself
// (powerShellMayWriteStatePath): one that only mentions a defense or claw
// word, or names the state in a known read-only command (Get-Content,
// Test-Path), keeps nothing, as a POSIX call with no writer does
// (rel-1-0-6:GAP-0448: long scripts that read the state or log a
// defenseclaw word were held in managed observe).
func StateNamingReading(command, home string, powershell bool) (reduced string, overflow, ok bool) {
	if powershell {
		if !powerShellMayWriteStatePath(command) {
			return "", false, true
		}
		return command, true, true
	}
	return StateNamingStatements(command, home)
}

// powerShellReadOnlyCommands are PowerShell commands, cmdlets and aliases
// that read or print and change no file.
var powerShellReadOnlyCommands = map[string]bool{
	"get-content": true, "gc": true, "cat": true, "type": true, "test-path": true, "get-item": true, "gi": true,
	"get-childitem": true, "gci": true, "ls": true, "dir": true, "select-string": true, "sls": true,
	"resolve-path": true, "rvpa": true, "get-filehash": true, "get-acl": true, "get-itemproperty": true, "gp": true,
	"split-path": true, "join-path": true, "write-host": true, "write-output": true, "echo": true,
	"select-object": true, "out-null": true, "out-string": true, "measure-object": true,
	"get-date": true,
}

var (
	powerShellLeadingAssignment = regexp.MustCompile(`^\$[A-Za-z_][\w:]*\s*=\s*`)
	powerShellDiscardRedirect   = regexp.MustCompile(`[0-9*]?>>?\s*\$null\b`)
	powerShellDescriptorCopy    = regexp.MustCompile(`[0-9*]?>&[0-9]+\b`)
	powerShellQuotedPath        = regexp.MustCompile(`\(\s*'[^']*'\s*\)`)
	powerShellLiteralAssignment = regexp.MustCompile(`(?i)^\$[a-z_]\w*\s*=\s*(?:[0-9]+|\$true|\$false|\$null|'[^']*'|"[^"]*")\s*$`)
	powerShellOutputVariable    = regexp.MustCompile(`(?i)(?:^|\s)-(?:outvariable|ov|pipelinevariable|pv)(?:\s+|:)(\+?)([a-z_]\w*)\b`)
	powerShellReadBlock         = regexp.MustCompile(`(?is)^\s*(?:foreach-object|where-object|%|\?)\s*\{(.*)\}\s*$`)
)

// These built-in commands do not install or replace PowerShell commands.
// Keep this narrower than arbitrary calls: a user function may change a
// global alias, while these commands leave the read command's binding alone.
var powerShellBindingNeutralCommands = map[string]bool{
	"get-date": true, "start-sleep": true, "get-location": true, "pwd": true,
	"get-process": true, "get-service": true, "measure-object": true,
	"out-null": true, "out-string": true,
}

// powerShellMayWriteStatePath reports a PowerShell call with a segment
// (split at ;, |, && and line ends outside quotes) that names the DefenseClaw
// state folder and is not proven
// read-only (powerShellSegmentReadOnly). The state folder is named as
// .defense... once quotes, backticks and backslashes are removed, in any
// case, or as a pattern with claw in it.
func powerShellMayWriteStatePath(command string) bool {
	stableBindings := true
	pathVariables := make(map[string]bool)
	pipelinePath := false
	for _, part := range powerShellStateSegments(command) {
		if part.previous != '|' {
			pipelinePath = false
		}
		segment := powerShellExecutableText(part.text)
		lower := strings.ToLower(strings.NewReplacer("'", "", "\"", "", "\\", "", "`", "").Replace(segment))
		names := strings.Contains(lower, ".defense") || strings.Contains(lower, "claw") && strings.ContainsAny(lower, "*?[")
		readOnly := stableBindings && (powerShellSegmentReadOnly(segment) || powerShellPipelineReadOnly(segment))
		literalAssignment := powerShellLiteralAssignment.MatchString(segment)
		assigned, hasAssignment := powerShellAssignedVariable(segment)
		outName, outAppend := powerShellOutputVariableName(segment)
		// A path-producing reader may hand its result to a later pipeline
		// stage. A script block in that stage can then write the path.
		if pipelinePath && !readOnly {
			return true
		}
		if names && !readOnly && !literalAssignment {
			return true
		}
		// A definite ordinary assignment replaces the previous path.
		// Unknown expressions keep the mark because their value may still
		// name state.
		if hasAssignment && !names && (readOnly || literalAssignment) {
			delete(pathVariables, assigned)
		}
		if outName != "" && !outAppend && !names && readOnly {
			delete(pathVariables, outName)
		}
		if names && (readOnly || literalAssignment) {
			if hasAssignment {
				pathVariables[assigned] = true
			}
			if outName != "" {
				pathVariables[outName] = true
			}
		} else if !readOnly && !literalAssignment {
			for name := range pathVariables {
				if powerShellReferencesVariable(segment, name) {
					return true
				}
			}
		}
		// An earlier command in the same scope may install an alias,
		// function or module command with a read-only name. Only a
		// segment known to leave command bindings alone preserves the
		// read proof for later segments.
		stableBindings = stableBindings && powerShellReadBindingsUnchanged(segment)
		pipelinePath = names && readOnly && powerShellPathProducingRead(segment) ||
			pipelinePath && readOnly && powerShellPipelinePreservesPath(segment)
	}
	return false
}

// powerShellStateSegments keeps separators inside quoted arguments in the
// same segment, and never splits inside a comment. previous identifies a
// pipeline stage, whose input can carry a path from the preceding segment.
type powerShellStateSegment struct {
	text     string
	previous byte
}

func powerShellStateSegments(command string) []powerShellStateSegment {
	var segments []powerShellStateSegment
	start := 0
	previous := byte(0)
	quote := byte(0)
	blockComment := false
	lineComment := false
	for i := 0; i < len(command); i++ {
		c := command[i]
		if lineComment {
			if c != '\n' && c != '\r' {
				continue
			}
			lineComment = false
		}
		if blockComment {
			if i+1 < len(command) && command[i:i+2] == "#>" {
				blockComment = false
				i++
			}
			continue
		}
		if quote == '\'' {
			if c == '\'' {
				if i+1 < len(command) && command[i+1] == '\'' {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		if c == '`' {
			i++
			continue
		}
		if quote == '"' {
			if c == '"' {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '<' && i+1 < len(command) && command[i+1] == '#' {
			blockComment = true
			i++
			continue
		}
		if c == '#' && (i == start || command[i-1] == ' ' || command[i-1] == '\t') {
			lineComment = true
			continue
		}
		if c == '&' && i+1 < len(command) && command[i+1] == '&' {
			segments = append(segments, powerShellStateSegment{command[start:i], previous})
			i++
			start = i + 1
			previous = '&'
			continue
		}
		if c == '|' && i+1 < len(command) && command[i+1] == '|' {
			segments = append(segments, powerShellStateSegment{command[start:i], previous})
			i++
			start = i + 1
			previous = ';'
			continue
		}
		if c == ';' || c == '|' || c == '\n' || c == '\r' {
			if (c == '\n' || c == '\r') && previous == '|' && strings.TrimSpace(command[start:i]) == "" {
				start = i + 1
				continue
			}
			segments = append(segments, powerShellStateSegment{command[start:i], previous})
			start = i + 1
			previous = c
		}
	}
	segments = append(segments, powerShellStateSegment{command[start:], previous})
	return segments
}

func powerShellExecutableText(segment string) string {
	return strings.TrimSpace(powerShellStripLineComment(powerShellStripBlockComments(segment)))
}

func powerShellAssignedVariable(segment string) (string, bool) {
	loc := powerShellLeadingAssignment.FindStringIndex(segment)
	if loc == nil {
		return "", false
	}
	name := strings.ToLower(strings.TrimSpace(segment[:strings.IndexByte(segment, '=')]))
	return name, !strings.Contains(name, ":")
}

func powerShellOutputVariableName(segment string) (string, bool) {
	// Quoted option-looking text is data, so blank it before reading an
	// OutVariable or PipelineVariable parameter.
	outside := []byte(segment)
	quote := byte(0)
	for i := range outside {
		c := outside[i]
		if c == '`' && i+1 < len(outside) {
			outside[i], outside[i+1] = ' ', ' '
			continue
		}
		if c == '\'' || c == '"' {
			switch quote {
			case 0:
				quote = c
			case c:
				quote = 0
			}
		}
		if quote != 0 || c == '\'' || c == '"' {
			outside[i] = ' '
		}
	}
	if match := powerShellOutputVariable.FindSubmatch(outside); match != nil {
		return "$" + strings.ToLower(string(match[2])), len(match[1]) != 0
	}
	return "", false
}

func powerShellPathProducingRead(segment string) bool {
	if loc := powerShellLeadingAssignment.FindStringIndex(segment); loc != nil {
		segment = segment[loc[1]:]
	}
	fields := strings.Fields(segment)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToLower(fields[0]) {
	case "get-item", "gi", "get-childitem", "gci", "ls", "dir", "resolve-path", "rvpa", "join-path", "split-path":
		return true
	}
	return false
}

// A read-only pipeline stage may pass the state path to a later writer.
// Keep only stages whose output can still be the input object or its FullName.
func powerShellPipelinePreservesPath(segment string) bool {
	fields := strings.Fields(segment)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToLower(fields[0]) {
	case "where-object", "?":
		return true
	case "select-object":
		return len(fields) >= 3 &&
			(strings.EqualFold(fields[1], "-ExpandProperty") || strings.EqualFold(fields[1], "-Property")) &&
			strings.EqualFold(fields[2], "FullName")
	case "foreach-object", "%":
		match := powerShellReadBlock.FindStringSubmatch(segment)
		if match == nil {
			return false
		}
		return powerShellPipelineValue(strings.TrimSpace(match[1]))
	}
	return false
}

func powerShellPipelineReadOnly(segment string) bool {
	match := powerShellReadBlock.FindStringSubmatch(segment)
	if match == nil {
		return false
	}
	for _, part := range powerShellStateSegments(match[1]) {
		if text := powerShellExecutableText(part.text); text != "" && !powerShellSegmentReadOnly(text) && !powerShellPipelineValue(text) {
			return false
		}
	}
	return true
}

func powerShellPipelineValue(text string) bool {
	return text == "$_" || strings.EqualFold(text, "$PSItem") ||
		strings.EqualFold(text, "$_.FullName") || strings.EqualFold(text, "$PSItem.FullName")
}

func powerShellReferencesVariable(segment, variable string) bool {
	text := strings.ToLower(segment)
	for start := 0; start < len(text); {
		index := strings.Index(text[start:], variable)
		if index < 0 {
			return false
		}
		end := start + index + len(variable)
		if end == len(text) || !strings.ContainsRune("_:", rune(text[end])) &&
			(text[end] < 'a' || text[end] > 'z') && (text[end] < '0' || text[end] > '9') {
			return true
		}
		start = end
	}
	return false
}

func powerShellReadBindingsUnchanged(segment string) bool {
	text := powerShellExecutableText(segment)
	if text == "" || powerShellSegmentReadOnly(text) || powerShellPipelineReadOnly(text) || powerShellLiteralAssignment.MatchString(text) {
		return true
	}
	if strings.ContainsAny(text, "(){}<>@`") {
		return false
	}
	fields := strings.Fields(text)
	return len(fields) > 0 && powerShellBindingNeutralCommands[strings.ToLower(fields[0])]
}

// powerShellSegmentReadOnly reports a segment that runs a known read-only
// command (powerShellReadOnlyCommands), optionally assigned to a variable,
// with no redirect but one to $null and no subexpression, script block,
// splat or here-string.
func powerShellSegmentReadOnly(segment string) bool {
	text := powerShellStripBlockComments(segment)
	text = strings.TrimSpace(powerShellStripLineComment(text))
	if loc := powerShellLeadingAssignment.FindStringIndex(text); loc != nil {
		text = text[loc[1]:]
	}
	text = powerShellDiscardRedirect.ReplaceAllString(text, " ")
	text = powerShellDescriptorCopy.ReplaceAllString(text, " ")
	text = powerShellQuotedPath.ReplaceAllStringFunc(text, func(path string) string {
		return strings.TrimSpace(path[1 : len(path)-1])
	})
	var safe bool
	text, safe = powerShellReadOnlySubexpressions(text)
	if !safe {
		return false
	}
	if strings.ContainsAny(text, "(){}<>@`") {
		return false
	}
	fields := strings.Fields(text)
	return len(fields) > 0 && powerShellReadOnlyCommands[strings.ToLower(fields[0])]
}

// powerShellReadOnlySubexpressions replaces only subexpressions whose command
// and nested arguments are already proven read-only. Other $() forms remain
// unresolved, including command invocation and a writer inside output text.
func powerShellReadOnlySubexpressions(text string) (string, bool) {
	var out strings.Builder
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '`' && quote != '\'' && i+1 < len(text) {
			out.WriteString(text[i : i+2])
			i++
			continue
		}
		if c == '\'' || c == '"' {
			switch quote {
			case 0:
				quote = c
			case c:
				quote = 0
			}
		}
		if quote != '\'' && c == '$' && i+1 < len(text) && text[i+1] == '(' {
			start := i + 2
			depth := 1
			innerQuote := byte(0)
			j := start
			for ; j < len(text) && depth > 0; j++ {
				switch text[j] {
				case '`':
					if innerQuote != '\'' && j+1 < len(text) {
						j++
					}
				case '\'', '"':
					switch innerQuote {
					case 0:
						innerQuote = text[j]
					case text[j]:
						innerQuote = 0
					}
				case '(':
					if innerQuote == 0 {
						depth++
					}
				case ')':
					if innerQuote == 0 {
						depth--
					}
				}
			}
			if depth != 0 {
				return "", false
			}
			inner := strings.TrimSpace(text[start : j-1])
			literal := powerShellSingleQuotedLiteral(inner)
			if !literal && (len(powerShellStateSegments(inner)) != 1 ||
				strings.Contains(inner, "$(") || !powerShellSegmentReadOnly(inner)) {
				return "", false
			}
			out.WriteString("value")
			i = j - 1
			continue
		}
		out.WriteByte(c)
	}
	return out.String(), true
}

func powerShellSingleQuotedLiteral(text string) bool {
	if len(text) < 2 || text[0] != '\'' || text[len(text)-1] != '\'' {
		return false
	}
	for i := 1; i < len(text)-1; i++ {
		if text[i] != '\'' {
			continue
		}
		if i+1 >= len(text)-1 || text[i+1] != '\'' {
			return false
		}
		i++
	}
	return true
}

func powerShellStripLineComment(text string) string {
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '`':
			i++
		case '\'', '"':
			switch quote {
			case 0:
				quote = text[i]
			case text[i]:
				quote = 0
			}
		case '#':
			if quote == 0 && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t') {
				return text[:i]
			}
		}
	}
	return text
}

// powerShellStripBlockComments removes comments only outside string
// literals. A double-quoted string may execute $(); comment-shaped text
// inside it must stay visible to the read-only check.
func powerShellStripBlockComments(text string) string {
	var out strings.Builder
	quote := byte(0)
	for i := 0; i < len(text); {
		if quote == 0 && strings.HasPrefix(text[i:], "<#") {
			start := i
			end := strings.Index(text[i+2:], "#>")
			if end < 0 {
				out.WriteString(text[start:])
				break
			}
			i += end + 4
			out.WriteByte(' ')
			continue
		}
		c := text[i]
		if c == '`' && quote != '\'' && i+1 < len(text) {
			out.WriteString(text[i : i+2])
			i += 2
			continue
		}
		if c == '\'' || c == '"' {
			switch quote {
			case 0:
				quote = c
			case c:
				if i+1 < len(text) && text[i+1] == c {
					out.WriteByte(c)
					i++
				} else {
					quote = 0
				}
			}
		}
		out.WriteByte(c)
		i++
	}
	return out.String()
}

// stateStatementReadOnly reports a statement proven to change no file: the
// known read-only commands (actionKnownReadOnlyShell), or prints and tests
// (echo, printf, test, [, true, false, :) and the read-only DefenseClaw
// commands, with no redirect but a discarded one (2>&1, >/dev/null), no
// assignment, substitution or function. Anything else may write.
func stateStatementReadOnly(text, home string) bool {
	return stateStatementReadOnlyWithBindings(text, home, nil)
}

func stateStatementReadOnlyWithBindings(text, home string, shadowed map[string]bool) bool {
	file, parsed := parseShell(text)
	if !parsed {
		return false
	}
	if len(shadowed) > 0 {
		unsafe := false
		syntax.Walk(file, func(node syntax.Node) bool {
			call, isCall := node.(*syntax.CallExpr)
			if !isCall || len(call.Args) == 0 {
				return true
			}
			program, known := staticProgramWord(call.Args[0], home)
			if !known || !strings.ContainsRune(program, '/') &&
				(shadowed[program] || shadowed["*"]) {
				unsafe = true
			}
			return !unsafe
		})
		if unsafe {
			return false
		}
	}
	if actionKnownReadOnlyShell(file, home) {
		return true
	}
	seen, safe := false, true
	syntax.Walk(file, func(node syntax.Node) bool {
		if !safe {
			return false
		}
		switch node := node.(type) {
		case *syntax.Redirect:
			if !actionDiscardRedirect(node, home) {
				safe = false
			}
			return false
		case *syntax.FuncDecl, *syntax.DeclClause, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			safe = false
			return false
		case *syntax.CallExpr:
			if len(node.Args) == 0 || len(node.Assigns) != 0 {
				safe = false
				return false
			}
			program, known := staticProgramWord(node.Args[0], home)
			if !known {
				safe = false
				return false
			}
			switch programBase(program) {
			case "echo", "printf", "test", "[", "true", "false", ":":
			case "defenseclaw":
				sub := ""
				if len(node.Args) > 1 {
					sub, _ = StaticWord(node.Args[1], home)
				}
				switch sub {
				case "status", "version", "--version", "help", "--help":
				default:
					safe = false
				}
			default:
				safe = false
			}
			seen = true
			return true
		}
		return true
	})
	return seen && safe
}

// stepFollows reports that a path goes on with a name or a dot-dot step after
// the current component. Empty and dot components name the same directory.
func stepFollows(parts []string) bool {
	for _, part := range parts {
		if part != "" && part != "." {
			return true
		}
	}
	return false
}

// pipedInputCalls are the calls that read the output of the pipeline stage
// before them (every stage after the first): a PowerShell parameter can bind
// from that input (rel-1-0-10:GAP-0849).
func pipedInputCalls(file *syntax.File) map[*syntax.CallExpr]bool {
	piped := make(map[*syntax.CallExpr]bool)
	syntax.Walk(file, func(node syntax.Node) bool {
		if pipe, ok := node.(*syntax.BinaryCmd); ok && (pipe.Op == syntax.Pipe || pipe.Op == syntax.PipeAll) && pipe.Y != nil {
			if call, isCall := pipe.Y.Cmd.(*syntax.CallExpr); isCall {
				piped[call] = true
			}
		}
		return true
	})
	return piped
}
