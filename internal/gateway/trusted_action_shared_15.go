// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

func trustedActionLowerSeverity(current, ceiling string) string {
	rank := func(severity string) int {
		switch strings.ToUpper(strings.TrimSpace(severity)) {
		case "CRITICAL":
			return 4
		case "HIGH":
			return 3
		case "MEDIUM":
			return 2
		case "LOW":
			return 1
		default:
			return 0
		}
	}
	if rank(current) > rank(ceiling) {
		return ceiling
	}
	return current
}

func trustedActionCatalogRule(
	generation *compiledRulePackCategories,
	ruleID string,
) (string, *PatternRule, bool) {
	if generation == nil {
		return "", nil, false
	}
	return trustedActionCatalogRuleInCategories(generation.categories, ruleID)
}

func trustedActionCatalogRuleInCategories(
	categories []ruleCategory,
	ruleID string,
) (string, *PatternRule, bool) {
	for categoryIndex := range categories {
		category := &categories[categoryIndex]
		for ruleIndex := range category.Rules {
			rule := &category.Rules[ruleIndex]
			if rule.ID == ruleID {
				return category.Name, rule, true
			}
		}
	}
	return "", nil, false
}

var trustedActionDispatchMaxCost = uint64(24_000_000)

type trustedActionBudget struct {
	consumed uint64
	reached  bool
	evals    map[trustedActionEvalKey]trustedActionEval
}

type trustedActionEvalKey struct {
	expression string
	view       int
}

type trustedActionEval struct {
	result semantic.Result
	code   semantic.EvalCode
}

// newTrustedActionBudget is an empty budget; shared is set for the members of
// a strictest combination, which judge a shared expression once.
func newTrustedActionBudget(shared bool) *trustedActionBudget {
	budget := &trustedActionBudget{}
	if shared {
		budget.evals = make(map[trustedActionEvalKey]trustedActionEval)
	}
	return budget
}

// spent reports whether the budget leaves no cost for another evaluation.
func (b *trustedActionBudget) spent() bool {
	done := b.consumed >= trustedActionDispatchMaxCost
	b.reached = b.reached || done
	return done
}

// judged reports whether candidate's expression has a result on the view
// numbered view that costs nothing more (a shared budget's evals).
func (b *trustedActionBudget) judged(candidate compiledSemanticRule, view int) bool {
	_, ok := b.evals[trustedActionEvalKey{expression: candidate.rule.Expression, view: view}]
	return ok
}

// eval judges candidate on projection, the view numbered view
// (trustedActionEvalKey), and charges its cost; for a shared budget once per
// expression and view, also after the budget is spent. ok is false when the
// budget had no cost left for a new evaluation or the new evaluation went
// past it: then the rule was not judged within the budget. A shared budget
// keeps that last result too, already paid for, for the members after.
func (b *trustedActionBudget) eval(ctx context.Context, candidate compiledSemanticRule, view int, projection *semanticpb.Facts) (result semantic.Result, code semantic.EvalCode, ok bool) {
	key := trustedActionEvalKey{expression: candidate.rule.Expression, view: view}
	if hit, cached := b.evals[key]; cached {
		return hit.result, hit.code, true
	}
	if b.spent() {
		return semantic.Result{}, code, false
	}
	result, code = candidate.program.EvalBool(ctx, projection)
	b.consumed += result.Cost
	if b.evals != nil && code == semantic.EvalOK {
		b.evals[key] = trustedActionEval{result: result, code: code}
	}
	if b.consumed > trustedActionDispatchMaxCost {
		b.reached = true
		return semantic.Result{}, code, false
	}
	return result, code, true
}

// noteMeetBudget says once per combination that its members' semantic rules
// of one action reached the budget, so rules past it were judged by their
// fallback lanes only.
func noteMeetBudget(generation *compiledRulePackCategories, budget *trustedActionBudget) {
	if generation == nil || generation.budgetNote == nil || budget == nil || !budget.reached {
		return
	}
	generation.budgetNote.Do(func() {
		fmt.Fprintf(os.Stderr, "[guardrail] strictest combination of profiles: the semantic rules of one action reached their cost budget (%d); the rules past it were judged by their fallback patterns\n",
			trustedActionDispatchMaxCost)
	})
}

type trustedActionRequest struct {
	preAnalyzedFacts *actionfacts.Facts
	Input            actionfacts.Input
	LegacyText       string
	Connector        string
	// ActionMode is the effective hook mode. Credential writes on prompt
	// notice-only connectors become enforceable only in this mode.
	ActionMode bool
	// PromptCanBlock is derived from the selected hook profile, not a remote
	// argument. A prompt-blocking surface keeps the existing alert disposition.
	PromptCanBlock     bool
	EnforcementCapable bool
	// PinnedOpenCodePatch comes from the authenticated hook contract/version,
	// never from model arguments. The pinned tool reads patchText only.
	PinnedOpenCodePatch bool
	// StrictPolicy grades an unverifiable extra argument as a block.
	StrictPolicy bool
	// PolicyTier and Tiers are the hook or proxy tier of the call and its
	// pack's tier table: the cell a tier gate reads (gateCeiling). Zero is
	// the default tier of decide.Builtin(); StrictPolicy reads strict.
	PolicyTier decide.Tier
	Tiers      *decide.Table
	// sessionID is the connector's session of the call, for the checks that
	// follow a session across calls (the page a browser tool has open).
	sessionID string
	// aliasPending commits cross-call link state only after the hook verdict.
	aliasPending *effectAliasPending
	// aliasTwin marks a reading inside a call's dispatch (a twin, a
	// simple-command pass, a here-string or state twin): the call's own
	// reading records its alias change (aliasPending), a twin records none
	// (GAP-2204).
	aliasTwin bool
	// paramsAlternativeTwin keeps each ambiguous params/envelope reading from
	// enumerating the same alternatives again.
	paramsAlternativeTwin bool
	// raiseOnlyReading prevents a runner twin from recursively creating runner twins.
	raiseOnlyReading bool
	// wrapperMemo shares one canonical AST wrapper plan across dispatch,
	// control guard, and twin readers for a single command text.
	wrapperMemo *canonicalWrapperMemo
	// ManagedInstall is set for a call judged by a managed enterprise install:
	// content the rules could not prove is judged as the strict tier judges it,
	// because a managed device fails closed.
	ManagedInstall             bool
	UnknownKeyPossibleOverflow bool
	// hostTwinDepth is the number of wrapper layers the call's parents used
	// reading it as a script (actionfacts.HostScriptReadings): one budget for a
	// call however its twins nest.
	hostTwinDepth int
	// hostTwinListed: the call is a statement, or a run of statements, of a
	// list already read one by one.
	hostTwinListed bool
	// hostScriptTwinOff turns the script reading off, so a test can compare a
	// call's findings with and without it (TestHostScriptTwinOnlyAddsFindings).
	// Production requests never set it.
	hostScriptTwinOff bool
	// podExecReading marks the reading of the command a pod exec runs
	// (podExecTwinRequests), which is not read for pod execs again.
	podExecReading   bool
	statementBounded bool
	// argvTextTwin marks the argv text twin of a word-list call
	// (argvTextTwinRequest), which is not twinned again.
	argvTextTwin bool
	// windowsTwinHosts, on a Windows reading twin (windowsReadingTwinRequests),
	// holds the script readings its call judges itself, which the twin leaves
	// out (judgedHostReadings, rel-1-0-10:GAP-1316).
	// ArtifactBody is set when LegacyText and Input.Command are the whole
	// body of a script the call runs (the artifact lane): its comments and
	// data are not tool-call text, so a migrated literal rule must match a
	// word the parse took from an executed command (GAP-1513).
	ArtifactBody bool
	// conflictSource is the tool call's argument object before a connector
	// projection took arguments out of Input.Args, for the conflicting-keys
	// check (conflictingToolArgumentKeys); nil when Input.Args is the object
	// the call carried.
	conflictSource *conflictingToolArgumentSource
	// capFloor is the cap floor of the hook call (withCapFloor), shared by
	// the call and its piece twins; capFloorSeen marks a request whose
	// floor is already registered (every other twin of it inherits that),
	// and capFloorDepth counts the piece twins above it.
	capFloorSeen  bool
	capFloorDepth int
	// DowngradeReadOnlyDataArgs is advisory-only. Bare executable names and
	// PowerShell cmdlets are not runtime-attested, so Action-mode adapters must
	// leave this false even when the argv shape is a static reader.
	DowngradeReadOnlyDataArgs bool
	// operandBounded marks the bounded reading of a call over the operand
	// bound (operandBoundDispatch): it is judged once, not bounded again.

	// statementBounded marks the statement-bounded reading of a call
	// (operandBoundDispatch). It only adds findings to the reading judged
	// before it, which has no path facts for the long statement, so an
	// operand the client map leaves out does not fail it closed.

	// A sandbox action may execute in a filesystem the gateway cannot see.
	SkipLocalFilesystemResolution bool
	// CopilotSharedLocalFile marks an exact file call decoded from a Local
	// body in the per-user CLI document. Its direct protected read has the same
	// file-action authority as its lexical path.
	CopilotSharedLocalFile bool
	// ProtectedHomeHook is set only from a kernel-verified managed hook peer.
	// Its gateway cannot inspect the caller's home when ProtectHome is active.
	ProtectedHomeHook bool
	// ManagedHookOverflowHold retains a bounded state reading on an
	// authenticated managed Windows hook without changing path resolution.
	ManagedHookOverflowHold bool
	// gitBashDrive marks a gitBashDriveView request (GAP-2577).
	gitBashDrive bool
	// staticOperandReading marks a DynamicOperandTwins reading judged behind
	// ProtectHome: for an operand the call as written left unknown in the
	// hook client map, the answer of the reading
	// (hookpaths.ReadingTargetPrefix) decides (GAP-2477).
	staticOperandReading bool
	// localLinkTwin marks the reading of a shell call with the words a link
	// moves spelled as their places (localCommandLinkTwinRequest).
	localLinkTwin bool
	// hereStringPipeReading marks the printf WORD | CMD reading of a bash
	// here-string (hereStringStateMutation). The call it reads got its own
	// any-program wrapper twin, which is read the same way; inside this
	// reading a read that the walk left as a pipe binds in a subshell, so
	// unwrapping a call next to it (command echo IFS=x) would prove a write
	// through the value the read replaces (rel-1-0-10:GAP-1083, GAP-1246).
	hereStringPipeReading bool
	// hereStringTwinsJudged leaves out the here-string readings
	// (hereStringReadingTwinRequest, hereStringStateMutation) of a wrapper
	// twin whose parent has a here-string reading twin: the parent's twin
	// printf WORD | sudo tee F has the wrapper twin printf WORD | tee F,
	// which is this twin's here-string reading, so each was judged twice,
	// and sudo tee F <<< WORD cost about 10 times ls (rel-1-0-10:GAP-1472).
	hereStringTwinsJudged bool
	// hereStringReadingJudged records that hereStringReadingTwinRequest already
	// translated this bash here-string to a valid POSIX pipe twin whose own
	// dispatch evaluates all rules and uncertain effects (GAP-0376).
	hereStringReadingJudged bool
	// ResolvedWriteTargets comes from the hook running as the real user.
	// A present empty map means the client inspected the action and found no
	// static write target; nil denotes missing or invalid client evidence.
	ResolvedWriteTargets map[string]string
	// ShellStartup is the shell startup of the agent's process, from the
	// hook client's header (nil: an older client; the gateway's own).
	ShellStartup *hookpaths.ShellStartup
	// ActiveAgentFileIdentities maps the hook client's file identity of each
	// instruction file the session loaded to that file, for a gateway that
	// cannot read it (hookpaths.LoadedIdentityPrefix).
	ActiveAgentFileIdentities map[string]string // loaded file -> identity
	// Hermes' native patch parser can reinterpret a symlink target containing
	// a line break as another file directive. Its write views require the
	// narrower patch-target proof, including in guest-directory views.
	patchTarget bool
	// strictPatchLinks is set for a patch target judged in the strict policy
	// tier: a target the managed hook resolved through a link is not trusted
	// there (hermesClientPatchTarget).
	strictPatchLinks bool
	// Sandbox absolute targets are guest names; their host-directory views
	// carry the filesystem proof.
	patchHostView   bool
	record          func(actionfacts.Facts, []RuleFinding)
	recordTelemetry func(trustedActionTelemetry)
	// recordEffectShadow receives the answer of the live shadow run of the
	// effect lane (guardrail.cascade.lanes.effects=shadow). Only the hook route sets it;
	// the dispatch takes it once, at the outermost call, and clears it so a
	// twin or child request never runs the lane again.
	recordEffectShadow func(EffectShadowResult)
	// effectLogin is the hook account's login for the effect lane
	// (effects.Options.Login), set at the outermost dispatch from the trusted
	// identity (effectActiveLogin).
	effectLogin string
	// preservedHookConfigTargets is set by inspect for this call alone. The
	// effect lane fills it from its one extraction; the legacy hook reader
	// consults it only for the exact proven preserving targets.
	preservedHookConfigTargets *effectKnownHookConfigTargets
	// Prevent recursive standalone evaluation of an already flattened command.

	// skipUncertainEffect suppresses redundant EvaluateUncertainEffects on
	// flattened simpleCommandPass children whose parent POSIX command already
	// parsed cleanly and ran EvaluateUncertainEffects with full script context.
	skipUncertainEffect bool
	// stateProofOnly limits the judgment to the rule that proves a write to
	// DefenseClaw state: a LoginGuess reading of a simple command keeps only
	// that proof (loginGuessProvedFinding), so no other rule needs to run.
	stateProofOnly bool
	// unplacedStatement marks a simple command of a sandbox call that the
	// walk placed in no folder (SimpleCommand.UnresolvedFolder): it is judged
	// unplaced, as on the laptop, so the guest placement of the call alone
	// reads it in the guest's directories (sandboxGuestPlacedInput).
	unplacedStatement bool
	// sendDestination marks the routing values of a message call, where its
	// text is sent (ToolInspectRequest.sendDestination): the call is a send
	// whatever the tool is named (trustedActionSendsMessage).
	sendDestination bool
	// overBudgetOmission, when set, is told that the authorized-keys proof
	// found only an operand that the client's bounded map left out because
	// it was full (hookpaths.BudgetKey, GAP-0146).
	overBudgetOmission *bool
	// unresolvedTarget, when set, is told that the authorized-keys proof
	// failed closed on an operand the managed hook client could not
	// resolve (an empty map value: an unreadable folder, a link loop) and
	// this gateway cannot resolve either (rel-1-0-2:GAP-0690).
	unresolvedTarget *bool
	// resolvedTarget, when set, is told that the code-owned target walk
	// confirmed a protected file rather than conservatively holding an
	// unresolved write.
	resolvedTarget *bool
	// unprovenTarget, when set, is told the class (hookpaths.UnprovenWriteTitle)
	// and the operand of an authorized-keys proof that held a write whose
	// target it could not resolve, rather than a protected file it found
	// (rel-1-0-10:GAP-0013). The operand is empty when no one operand was
	// at fault (a directory walk or a pattern the shell expands).
	unprovenTarget *unprovenWrite
	// nonWriteMention, when set, is told that the target scan held the call
	// only on words of statements that read a protected file, in a per-user
	// default or permissive install (ActionMentionsNoWriteRole): the finding
	// alerts, it does not block (rel-1-0-10:GAP-0018).
	nonWriteMention *bool
	// unknownMention, when set, is told that the target scan held the call
	// only on words of reader statements beside a program, pipe stage or
	// named sink it has no write model of (ActionMentionsNoKnownWrite): the
	// key finding alerts and the shared unknown-tier finding decides
	// (rel-1-0-10:GAP-0843).
	unknownMention *bool
	// evidenceCWD places a simple command whose cwd the gateway cannot see
	// (ProtectHome) where the managed hook client keyed its evidence: the
	// client's cwd followed through the command's static cd.
	evidenceCWD string
	// cwdPlacedRoot is the folder the hook ran a simple command of the call
	// from, when the walk read the command in another folder (after a cd):
	// the owners that place a path by the working folder itself
	// (cwdPlacedRule: the active .git/hooks of the project) place it by this
	// folder, as they do when the whole call is read (rel-1-0-10:GAP-1083).
	cwdPlacedRoot string
	// parentPatch is the whole shell call of a simple-command child. A stage
	// such as the apply_patch of @'...'@ | apply_patch reads an envelope that
	// only the whole text shows: when every apply_patch of that text reads a
	// literal envelope (hookpaths.ApplyPatchWriteTargets known), the child is
	// judged on those directive targets, not as a file-fed patch.
	parentPatch *actionfacts.Input

	// SandboxGuestCWD is a sandbox call's working directory in the guest's
	// namespace (sandboxHookGuestCWD); Input.CWD is its host mount. Only
	// the authorized-keys proofs and the guest reading
	// (sandboxGuestPlacedInput) read it, and only to add findings.
	SandboxGuestCWD string
	// guestToolCWDUnresolved marks a supplied workdir that the guest path
	// resolver cannot place. It must not fall back to the guest home.
	guestToolCWDUnresolved bool
	// sandboxGuest marks a call of an authenticated sandbox request
	// (isSandboxHookRequest), set once by dispatchTrustedActionOnce: it runs
	// in a Linux guest, so a walk this gateway cannot make on the guest's
	// files places its folders by the Linux guest layout, whatever OS the
	// gateway runs on (rel-1-0-10:GAP-2203).
	sandboxGuest bool
	// guestKeyReadCommand is the shell command a Substrate actor's kit
	// proved reads the actor's SSH private key in the actor's file system
	// (substrateGuestClaims): the private-key read proof of a request that
	// judges exactly that command holds (substrate-1 GAP-0471).
	guestKeyReadCommand string
	// guestProtectedWriteCommand is the shell command the kit's run of the
	// laptop's protected-target decision (hookpaths.ActionCommandDecision)
	// found writes a protected file in the actor's file system
	// (trustedExistingAuthorizedKeysSymlinkWrite, substrate-1 GAP-0471).
	guestProtectedWriteCommand string
	// guestLinkTwin marks the twin of a file-tool call whose path arguments
	// the kit resolved through a link (substrateGuestLinkTwinRequest).

	// guestCommandTwin marks the twin of a shell call whose path words the
	// kit placed through a link (substrateGuestCommandTwinRequests).
	guestCommandTwin bool
	// guestClaimHomePlaces reads, from a Substrate actor's kit facts, which
	// places of the actor's home only their owner can reach; nil without
	// such facts. guestHomePlaces is the view the home copy checks read:
	// nil (this host's file system) except on the command twin and where
	// only a kit claim holds a finding (homePlaceView, substrate-1
	// GAP-0549). guestWriteClaimOnly receives whether the kit's protected
	// write claim alone holds a key write.
	guestClaimHomePlaces homePlaceView
	guestHomePlaces      homePlaceView
	guestWriteClaimOnly  *bool
	// guestByNameOnly receives whether only the by-name reading of a
	// copy-mode actor's call in its guest folder (copyModeWholeCallByName)
	// found the protected target (substrate-1 GAP-0922).
	guestByNameOnly *bool
	// byNameGuestCWD is the guest folder of a copy-mode actor's call, for
	// the by-name reading (copyModeByNameGuestCWD); "" for every other call.
	// The outermost dispatch sets it, so every hook path (Claude Code,
	// Codex and the shared agent hook) gets it (substrate-1 GAP-0993).
	byNameGuestCWD string
	// windowsShellDialect is set when Input.DialectHint is inferred from
	// the call's command (agentHookWindowsShellDialect, Windows host hooks):
	// a command judged on its own (inspectSandboxShellToolPolicyCtx) then
	// has its hint inferred again from that command (GAP-0686).
	windowsShellDialect bool
	// windowsDialectReadings is set by the Windows hooks, which choose one shell
	// dialect per call: a call whose PowerShell reading is partial is also judged
	// as its readable statements (windowsReadingTwinRequests), never as another
	// shell.
	windowsDialectReadings bool
	// windowsPowerShellReading is the PowerShell reading the hook's dialect
	// selection made of a call it placed in no dialect; the readings above
	// reuse it instead of parsing the call again. nil: none.
	windowsPowerShellReading *windowsHintedReading
	// readingTwin marks a request that is itself one of those readings.
	readingTwin bool
	// posixReadingTwin is a Windows-dialect call of a shell tool that does
	// not name its shell (agy run_command): it is also judged in the POSIX
	// reading it had before the Windows dialect, and what that reading
	// proves is kept (posixReadingTwinRequest, rel-1-0-10:GAP-0850).
	posixReadingTwin bool
	// launcherDepth is the number of shell launchers whose body this request
	// reads (launcherBodyTwinRequest), bounded by maxLauncherBodyDepth.
	launcherDepth int
	// generation is the rule generation the call is judged with; nil: the
	// request profile's (snapshotRulePackGenerationFor). A caller that
	// combines several dispatches of one request judges each with each
	// member's generation of a strictest combination of profiles
	// (promotedArtifactFindings).
	generation *compiledRulePackCategories
	// budget is the semantic cost budget the call is judged within; nil: a
	// new one. The dispatches of the members of a strictest combination of
	// profiles for one action share one (trustedActionBudget).
	budget *trustedActionBudget
	// targetMemo keeps the hook path readers' file system answers for the
	// whole evaluation: the call, its twins and its simple-command passes
	// (hookpaths.TargetMemo, rel-1-0-2:GAP-0568). dispatchTrustedAction
	// makes it; a copy of the request shares it.
	targetMemo *hookpaths.TargetMemo
	// accountLookup shares one bounded NSS answer across the outer call and
	// its wrapper child readings. A slow source must not flip one verdict.
	accountLookup *accountLookupMemo
	// simpleMemo keeps the simple commands of the call, read once for the
	// statement budget and again for the pass of every profile member over the
	// same input and facts. dispatchTrustedAction makes it; a copy of the
	// request shares it, and a child command with another input reads its own.
	simpleMemo        *trustedSimpleMemo
	simpleCommandPass bool
	// guestMemo keeps the guest placement of the call (guestReadingMemo):
	// the placed children, the split-gap reading and the sandbox hook-config
	// guard read the same guest input. A copy of the request shares it.
	guestMemo *guestReadingMemo
	// hookCall is the hook call of the dispatch that judges the request
	// (dispatchTrustedActionOnce), set for the readings it runs on its own
	// goroutine while the call is open: a nested dispatch and the private-key
	// reader use it without finding it again (hookpaths.JoinHookCall; each
	// find off Windows is a traceback of the goroutine's stack). The zero
	// Call finds it as before. It is no part of what the request asks
	// (trustedDispatchMemoKeyOf), and a request handed to another goroutine
	// drops it (scheduleEffectShadow).
	hookCall hookpaths.Call
	// inlineTierNested marks a request derived from one already dispatched:
	// only the outermost call applies the inline hand-off tier
	// (withInlineHandoffTier).
	inlineTierNested bool
	// skipRunTimeShellTwin leaves out the run-time shell reading
	// (runTimeShellTwinRequest) of this request and the requests derived from
	// it. The here-string probe of the state mutation proof sets it: the
	// reading of the call itself judges the shell script of the here-string
	// once, the probe asks only whether the script reaches state, and the
	// reading of its pipe twin was the same script judged a second time
	// (rel-1-0-10:GAP-1088). The here-string reading twin sets it when the
	// call has a run-time shell reading of its own: printf WORD | bash -c
	// TEXT judged the script that bash -c TEXT judges already, and
	// bash <<< 'defenseclaw-gateway stop' cost about 12 times ls
	// (rel-1-0-10:GAP-1472).
	skipRunTimeShellTwin bool
}

type trustedSimpleMemo struct {
	mu      sync.Mutex
	set     bool
	input   actionfacts.Input
	facts   actionfacts.Facts
	simples []actionfacts.SimpleCommand
}

type trustedActionTelemetry struct {
	ParserUncertaintyCount              int64
	ParserUncertaintyCatalogMatchCount  int64
	ParserUncertaintyShadowFindingCount int64
}

func (t *trustedActionTelemetry) merge(other trustedActionTelemetry) {
	t.ParserUncertaintyCount += other.ParserUncertaintyCount
	t.ParserUncertaintyCatalogMatchCount += other.ParserUncertaintyCatalogMatchCount
	t.ParserUncertaintyShadowFindingCount += other.ParserUncertaintyShadowFindingCount
}

// widen raises each count of t to other's where that is larger: a call
// judged with the rules of several generations counts its parse once.
func (t *trustedActionTelemetry) widen(other trustedActionTelemetry) {
	t.ParserUncertaintyCount = max(t.ParserUncertaintyCount, other.ParserUncertaintyCount)
	t.ParserUncertaintyCatalogMatchCount = max(t.ParserUncertaintyCatalogMatchCount, other.ParserUncertaintyCatalogMatchCount)
	t.ParserUncertaintyShadowFindingCount = max(t.ParserUncertaintyShadowFindingCount, other.ParserUncertaintyShadowFindingCount)
}

func (t trustedActionTelemetry) empty() bool {
	return t.ParserUncertaintyCount == 0 &&
		t.ParserUncertaintyCatalogMatchCount == 0 &&
		t.ParserUncertaintyShadowFindingCount == 0
}

// withoutHookCall is request with no hook call (trustedActionRequest.hookCall):
// for a reading on another goroutine, which finds its own.
func (request trustedActionRequest) withoutHookCall() trustedActionRequest {
	request.hookCall = hookpaths.Call{}
	return request
}

var cmdRedefiningCommands = map[string]bool{
	"function": true, "alias": true, "unalias": true, "hash": true, "enable": true,
	"eval": true, "source": true, "trap": true, ".": true,
}

// ActionFacts' executing mutation role plus the physical active target
// authorize the observe-mode exception. A static shell redirect is independently
// proven even when unrelated command analysis leaves the action partial. The
// hook's resolved target map is preferred; a managed call can use only an
// OS-proved active-state hard link when that map has no entry.

// placedStatementStateWrite reads each top-level statement of a ; / && / ||
// list alone, in every directory the shell may run it in, when the whole
// list is not proven: a pushd leaves the analysis partial, so pushd
// /missing; cp a.txt ../.defenseclaw/config.yaml had no proof, although the
// failed pushd leaves the shell where it was and the cp writes the state
// file (GAP-2574). A statement proven alone that mutates active state is
// the state write; it only adds this block. The reading needs a cd, pushd or
// popd program word in the call (hookpaths.ChangesDirectory), not those
// letters anywhere in its text: a home under a folder named 1cd7970ba0a3
// turned it on and raised the severity of a call with no directory change
// (rel-1-0-10:GAP-1014).
func placedStatementStateWrite(facts actionfacts.Facts, request trustedActionRequest) bool {
	if request.Input.DialectHint != actionfacts.DialectPOSIX && request.Input.DialectHint != "" {
		return false
	}
	text, known := trustedBashCommandInput(request.Input)
	if !known || !hookpaths.ChangesDirectory(text) {
		return false
	}
	facts, request = protectedHomePlacedReading(facts, request)
	home := facts.EnforcementProjection().ActiveHome
	if home == "" || !filepath.IsAbs(request.Input.CWD) {
		return false
	}
	statements, placed := hookpaths.TopLevelStatements(text, request.Input.CWD, home)
	if !placed || len(statements) < 2 {
		return false
	}
	for _, statement := range statements {
		input := request.Input
		input.Args, input.Argv, input.Command, input.CWD = nil, nil, statement.Command, statement.Dir
		projected := actionfacts.Analyze(input).EnforcementProjection()
		if projected.ActiveHome == "" || !projected.Authoritative() || !projected.EnforcementEligible() {
			continue
		}
		for _, candidate := range projected.Paths {
			command, ok := integrityCommandByID(projected, candidate.CommandID)
			if !ok || !stateCommandMutatesPath(command, candidate) {
				continue
			}

			switch active, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(candidate.Resolved, projected.ActiveHome); {
			case !complete:
				return true
			case same:
				candidate.Resolved = active
			}
			if matchesActiveDefenseClawState(projected, candidate) {
				return true
			}
		}
	}
	return false
}
