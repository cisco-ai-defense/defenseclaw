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

package gateway

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

const (
	builtInMatchReasonPrefix          = "matched: "
	detectionOnlyToolCallReasonPrefix = "detection-only: tool-call patterns alone cannot block; "
)

// A period keeps this fixed title inside one finding label. Semicolons split
// independent verdicts in agentMatchedRules.
const unprovenWriteGuidance = ". Use a literal path or split the command"

// trustedBuiltInMatchReason reports whether reason consists exclusively of
// exact rule ID/title pairs from the compiled-in catalog. The equality check
// is deliberately stricter than a character allow-list: scanner-provided
// titles can contain matched literals that merely look like harmless metadata.
func trustedBuiltInMatchReason(reason string) bool {
	body, ok := strings.CutPrefix(reason, builtInMatchReasonPrefix)
	if !ok || body == "" {
		return false
	}
	labels := splitMatchLabels(body)
	if len(labels) == 0 || len(labels) > 5 {
		return false
	}
	for _, label := range labels {
		if !trustedBuiltInFindingLabel(label) {
			return false
		}
	}
	return true
}

// matchLabelStart opens every "<rule-id>:<title>" label of a matched reason.
var matchLabelStart = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}:`)

// splitMatchLabels splits the body of a "matched: " reason into its labels.
// Labels are joined with ", ", and a rule title may hold ", " too ("P0 marker,
// off by default (high)"), so a piece that does not open with a rule ID and a
// colon continues the label before it. A title that happens to look like a
// label start splits early; its label then matches no known rule and the
// message keeps the bare rule ID.
func splitMatchLabels(body string) []string {
	var labels []string
	for _, piece := range strings.Split(body, ", ") {
		if n := len(labels); n > 0 && !matchLabelStart.MatchString(piece) {
			labels[n-1] += ", " + piece
			continue
		}
		labels = append(labels, piece)
	}
	return labels
}

func trustedBuiltInFindingLabel(label string) bool {
	for _, category := range defaultRuleCategories() {
		for _, rule := range category.Rules {
			base := rule.ID + ":" + rule.Title
			if label == base || label == base+obfuscatedFindingLabelSuffix {
				return true
			}
		}
	}
	// The authorized-keys block after an archive extraction (GAP-1555), of an
	// unresolved write target and of unread writes (GAP-2464, GAP-2386).
	if label == "persistence.ssh_authorized_keys_command:"+archiveBeforeWriteTitle ||
		label == "persistence.ssh_authorized_keys_command:"+unresolvedWriteTargetTitle ||
		label == "persistence.ssh_authorized_keys_command:"+unreadWriteToolCallTitle ||
		label == "persistence.ssh_authorized_keys_command:"+unreadWriteTargetTitle ||
		label == "persistence.ssh_authorized_keys_command:"+sandboxRuntimeWriteTargetTitle {
		return true
	}
	if title, ok := strings.CutPrefix(label, "persistence.ssh_authorized_keys_command:"); ok {
		if isSSHControlFileTitle(title) {
			return true
		}
		if classTitle, hasGuidance := strings.CutSuffix(title, unprovenWriteGuidance); hasGuidance &&
			hookpaths.IsUnprovenWriteTitle(classTitle) {
			return true
		}
	}
	// A built-in CodeGuard rule on a file write (GAP-2029).
	for _, rule := range scanner.BuiltinRulesMeta() {
		if label == rule.ID+":"+strings.TrimSpace(rule.Title) {
			return true
		}
	}
	return false
}

// logDisplayReason is the stderr diagnostic form of a verdict reason or
// finding label. A "matched: <rule-id>:<title>, ..." reason, or a single
// "<rule-id>:<title>" label, whose every label is a compiled-in or loaded
// rule-pack rule keeps its titles: they are the pack author's static text.
// Anything else goes through redaction.Reason. Before, the generic redaction
// kept the rule id and hashed the title, so "ENT-EMAIL-BULK:Email address"
// logged as "ENT-EMAIL-BULK:<redacted len=13 sha=f2488fd4>", which reads as a
// 13-byte match span that exists nowhere in the request (substrate-1:GAP-0159
// side finding).
func logDisplayReason(reason string) string {
	if redaction.Reveal() || reason == "" {
		return reason
	}
	body, matched := strings.CutPrefix(reason, builtInMatchReasonPrefix)
	if !matched {
		body = reason
	}
	labels := splitMatchLabels(body)
	if len(labels) == 0 {
		return redaction.Reason(reason)
	}
	for _, label := range labels {
		id, title, ok := strings.Cut(label, ":")
		if !ok || (!trustedBuiltInFindingLabel(label) && !activeRulePackLabel(id, title)) {
			return redaction.Reason(reason)
		}
	}
	return reason
}

// trustedShipAuthoredReason reports a reason DefenseClaw wrote from its own
// text only: catalog rule labels, CodeGuard counts, the unparsed and
// oversize refusals, the install-window refusal and the session-start gate
// refusals. Such a reason is guidance (what happened, what to run), and
// redacting it left the agent with hashes instead of the repair (GAP-2643).
func trustedShipAuthoredReason(reason string) bool {
	return trustedRefusalReason(reason) || trustedSessionStartGateReason(reason)
}

// trustedRefusalReason is trustedShipAuthoredReason without the session-start
// wrapper, so the reason a blocked start recorded is checked once.
func trustedRefusalReason(reason string) bool {
	return trustedBuiltInMatchReason(reason) || trustedCodeGuardHookReason(reason) ||
		trustedUnparsedToolCallReason(reason) || trustedStrictInstallWindowReason(reason) ||
		trustedHookSideRefusalReason(reason) || trustedCodexStartRegistrationRefusal(reason) ||
		trustedDecisionModelReason(reason) ||
		trustedIdentityRefusalReason(reason)
}

// decisionModelReason is the whole of a block or confirmation reason the
// decision model gave (runDecisionAlone, runToolDecision): DefenseClaw's own
// words around two numbers it formatted, no tool-call text.
var decisionModelReason = lazyregexp.New(`^decision-model: (confident block \(risk [01]\.\d\d >= [01]\.\d\d\)|(allow|confirm|block) \(risk [01]\.\d\d\), needs a person's confirmation)$`)

// trustedDecisionModelReason keeps a decision-model reason readable on agent
// surfaces: the ask showed it as two redaction tokens.
func trustedDecisionModelReason(reason string) bool {
	return decisionModelReason.MatchString(reason)
}

// agentDisplayReason keeps exact, ship-authored catalog metadata readable on
// agent surfaces under the default compatibility policy while retaining the
// existing scrub for every free-form or scanner-authored reason. Explicit
// managed policies remain authoritative in both directions.
func agentDisplayReason(reason string, policy redaction.SinkPolicy) string {
	if policy != redaction.SinkPolicyDefault {
		return redaction.ReasonForSink(reason, policy)
	}
	if trustedShipAuthoredReason(reason) {
		return reason
	}
	return redaction.ReasonForAgent(reason)
}

// notificationDisplayReason applies the same narrow catalog carve-out to OS
// notifications only under the default compatibility policy. An explicit
// managed-enterprise redact directive remains authoritative. An LLM judge
// verdict (alone or after a rule match) is worded the way the agent reads it
// ("LLM judge: personal data or credentials"), not as raw judge labels with
// redaction tokens (GAP-1981).
func notificationDisplayReason(reason string, policy redaction.SinkPolicy) string {
	if policy == redaction.SinkPolicyDefault && trustedShipAuthoredReason(reason) {
		return reason
	}
	if policy == redaction.SinkPolicyDefault && !managedEnterpriseActive.Load() {
		if subject := agentAssetPolicySubject(reason); subject != "" {
			return subject
		}
		// The MCP admission verdict, as the agent reads it: the terminal
		// fallback showed a refused launcher as redacted spans
		// (rel-1-0-6:GAP-0258).
		if subject := agentMCPAdmissionSubject(reason); subject != "" {
			return subject
		}
		if subject := agentJudgeSubject(reason); subject != "" {
			return subject
		}
		if subject := agentRuleAndJudgeSubject(reason); subject != "" {
			return subject
		}
	}
	return redaction.ReasonForSink(reason, policy)
}

// defaultSinkDisplayReason applies the catalog carve-out to compatibility
// response bodies only when no managed override is active.
func defaultSinkDisplayReason(reason string, policy redaction.SinkPolicy) string {
	if policy == redaction.SinkPolicyDefault && trustedShipAuthoredReason(reason) {
		return reason
	}
	return redaction.ReasonForSink(reason, policy)
}

// standaloneEnterpriseActive records whether the running deployment is the
// standalone enterprise profile, where the organization's policy decides.
// Wired next to managedEnterpriseActive by NewSidecar and the config reload.
var standaloneEnterpriseActive atomic.Bool

func setStandaloneEnterpriseActive(v bool) { standaloneEnterpriseActive.Store(v) }

// agentRuleIDPattern is the shape of a rule ID an agent message may name.
var agentRuleIDPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// agentBlockNoRetry ends every policy block the agent receives. An agent that
// got only the rule name sometimes rewrote the blocked command to get the
// same result; the sentence tells it the block is final.
const agentBlockNoRetry = "Do not retry it in another form."

// agentReviewAction is the action agentVerdictReason words for a
// confirmation the connector cannot ask for: the gateway answers it with an
// alert, so the call runs.
const agentReviewAction = "review"

// agentVerdictReason words a block or a confirmation of a local policy rule
// for the agent's user. The bare "matched: <rule-id>:<title>" reason, with a
// custom rule's title replaced by a "<redacted len=N sha=...>" token, read
// like a broken hook, and users (and the model) went looking in their own
// agent settings. The message says DefenseClaw made the decision under the
// organization's policy (standalone enterprise) or DefenseClaw policy
// (per-user), names the rules by ID (a compiled-in or rule-pack rule keeps
// its title), and a block tells the agent not to retry the action in another
// form. The audit record keeps the full source reason. A confirmation the
// connector cannot ask for (agentReviewAction) says DefenseClaw flagged the
// action for review.
//
// Other actions and any other reason (a configured block message, a
// foreign-hook or AI Defense verdict) keep displayReason. Secure Client
// keeps its pinned wording: a managed deployment, an explicit managed
// redaction directive, or the managed agent-reason carve-out (which hands
// the agent the raw reason) leave displayReason unchanged.
func agentVerdictReason(action, sourceReason, displayReason string, policy redaction.SinkPolicy) string {
	reason := agentVerdictReasonOf(action, sourceReason, displayReason, policy)
	if action == "block" {
		reason = withUnclearedReadNote(reason, sourceReason)
	}
	return reason
}

func agentVerdictReasonOf(action, sourceReason, displayReason string, policy redaction.SinkPolicy) string {
	if action != "block" && action != "confirm" && action != agentReviewAction {
		return displayReason
	}
	if managedEnterpriseActive.Load() || policy != redaction.SinkPolicyDefault {
		return displayReason
	}
	if action == "block" {
		if sentence := agentMCPAdmissionPendingSentence(sourceReason); sentence != "" {
			return sentence
		}
		if sentence := agentProjectSkillPendingSentence(sourceReason); sentence != "" {
			return sentence
		}
		if subject := agentJudgeUnavailableSubject(sourceReason); subject != "" {
			return agentBlockSentence(subject)
		}
	}
	subject := agentReasonSubject(sourceReason)
	if action == "block" && subject != "" {
		return agentBlockSentence(subject)
	}
	if displayReason == sourceReason && !trustedBuiltInMatchReason(sourceReason) {
		return displayReason
	}
	rules := agentMatchedRules(sourceReason)
	if rules == "" {
		return displayReason
	}
	standalone := standaloneEnterpriseActive.Load()
	switch {
	case action == "block":
		return agentBlockSentence(rules)
	case action == agentReviewAction && standalone:
		return "DefenseClaw flagged this action for review under your organization's policy (" + rules + ")."
	case action == agentReviewAction:
		return "DefenseClaw policy flagged this action for review (" + rules + ")."
	default:
		return agentConfirmSentence(rules)
	}
}

// agentBlockSentence is the block an agent and its user read for subject
// (the deciding rules, a judge verdict or a block-list entry; "" when none
// can be named). Host hooks (agentVerdictReason) and sandbox hooks
// (sandboxVerdictReason) share it, so one rule reads the same wherever the
// connector runs (GAP-1885).
func agentBlockSentence(subject string) string {
	detail := ""
	if subject != "" {
		detail = " (" + subject + ")"
	}
	if standaloneEnterpriseActive.Load() {
		return "DefenseClaw blocked this action under your organization's policy" + detail + ". " +
			agentBlockNoRetry + " Contact your administrator if you need it allowed."
	}
	return "DefenseClaw policy blocked this action" + detail + ". " + agentBlockNoRetry
}

// agentConfirmSentence is agentBlockSentence for a confirmation.
func agentConfirmSentence(subject string) string {
	detail := ""
	if subject != "" {
		detail = " (" + subject + ")"
	}
	if standaloneEnterpriseActive.Load() {
		return "DefenseClaw needs your confirmation for this action under your organization's policy" + detail + "."
	}
	return "DefenseClaw policy needs your confirmation for this action" + detail + "."
}

// agentReasonSubject words a ship-authored reason that is not a plain local
// rule match (a block-list entry, an asset-policy decision, an MCP install
// admission verdict, an LLM judge verdict alone or after a rule match) the way
// the agent reads it, or returns "" for any other reason. agentVerdictReason
// puts it in the block sentence and agentObservedReason in the observe notice,
// so both modes name the same thing.
func agentReasonSubject(sourceReason string) string {
	for _, word := range []func(string) string{
		agentBlockListSubject,
		agentAssetPolicySubject,
		agentMCPAdmissionSubject,
		agentJudgeSubject,
		agentRuleAndJudgeSubject,
	} {
		if subject := word(sourceReason); subject != "" {
			return subject
		}
	}
	return ""
}

// agentObservedReason names the rules of a finding DefenseClaw lets through
// (observe mode, or an alert) the way agentVerdictReason names them in a
// block: "rule R1: Title". The observe notice used to show a rule pack's
// title as a "<redacted len=N sha=...>" token while the action-mode block
// printed it (GAP-1187), and an MCP server its install admission rejected
// read as a row of redacted spans while the block named the server
// (rel-1-0-6:GAP-0198): the notice words every reason the block words
// (agentReasonSubject). The gates are agentVerdictReason's: a managed
// deployment or an explicit redaction directive keeps displayReason, and so
// does any other reason.
func agentObservedReason(action, sourceReason, displayReason string, policy redaction.SinkPolicy) string {
	if action == "block" || action == "confirm" || action == agentReviewAction {
		return displayReason
	}
	if managedEnterpriseActive.Load() || policy != redaction.SinkPolicyDefault {
		return displayReason
	}
	if sentence := agentMCPAdmissionAllowedSentence(sourceReason); sentence != "" {
		return sentence
	}
	if subject := agentReasonSubject(sourceReason); subject != "" {
		return subject
	}
	if displayReason == sourceReason && !trustedBuiltInMatchReason(sourceReason) {
		return displayReason
	}
	if rules := agentMatchedRules(sourceReason); rules != "" {
		return rules
	}
	return displayReason
}

// agentBlockListReasonPattern matches the two ship-authored block-list
// reasons (inspect.go): `tool "<name>" is on the static block list` and
// `mcp server "<name>" is blocked`. The name is the tool or server the agent
// itself called; any other text fails the match and stays redacted.
var agentBlockListReasonPattern = lazyregexp.New(
	`^(tool|mcp server) "([A-Za-z0-9][A-Za-z0-9._:@/-]{0,127})" (?:is on the static block list|is blocked)$`)

// agentJudgeUnavailableSubject only projects a complete, product-authored
// strict refusal. Preserve rule IDs from the leading local match only.
// Other lanes may add arbitrary reasons after it.
func agentJudgeUnavailableSubject(reason string) string {
	if !strings.Contains(reason, judgeNoVerdictReasonPrefix) {
		return ""
	}
	for part := range strings.SplitSeq(reason, "; ") {
		body, ok := strings.CutPrefix(part, judgeNoVerdictReasonPrefix)
		if !ok {
			continue
		}
		how, _, _ := strings.Cut(body, "): ")
		if part != judgeNoVerdictReason(judgeNoVerdictStrict, how) {
			continue
		}
		var explanation string
		switch how {
		case judgeFallbackError:
			explanation = "the LLM judge returned an error"
		case judgeFallbackTimeout:
			explanation = "the LLM judge timed out"
		case judgeFallbackLate:
			explanation = "the LLM judge answered too late"
		case judgeFallbackBusy:
			explanation = "the LLM judge was busy"
		case judgeFallbackBudget:
			explanation = "the hook ran out of time to consult the LLM judge"
		case "no verdict":
			explanation = "the LLM judge gave no verdict"
		default:
			continue
		}
		subject := judgeUnavailableFinding + ": " + explanation + " and strict policy requires a verdict"
		local, _, _ := strings.Cut(strings.TrimPrefix(reason, detectionOnlyToolCallReasonPrefix), "; ")
		if strings.HasPrefix(local, builtInMatchReasonPrefix) {
			if rules := agentMatchedRuleSubject(local, false); rules != "" {
				return rules + ". " + subject
			}
		}
		return subject
	}
	return ""
}

// agentJudgeKinds words the LLM judge reasons (llm_judge.go) for the agent.
// The judge's own text can quote the prompt, so only its kind is named.
var agentJudgeKinds = []struct{ prefix, words string }{
	{"judge-pii: ", "personal data or credentials"},
	{"judge-exfil: ", "possible data exfiltration"},
	{"judge-injection: ", "prompt injection"},
	{"judge-tool-injection: ", "tool-call injection"},
}

// agentJudgeSubject words a reason that starts with an LLM judge verdict
// ("LLM judge: personal data or credentials, possible data exfiltration"),
// or returns "" for any other reason. The redacted judge text read like a
// broken hook ("judge-pii: Password: <redacted len=22 sha=...>") (GAP-1564).
func agentJudgeSubject(reason string) string {
	if !strings.HasPrefix(reason, "judge-") {
		return ""
	}
	var kinds []string
	for _, part := range strings.Split(reason, "; ") {
		for _, kind := range agentJudgeKinds {
			if strings.HasPrefix(part, kind.prefix) && !slices.Contains(kinds, kind.words) {
				kinds = append(kinds, kind.words)
			}
		}
	}
	if len(kinds) == 0 {
		return ""
	}
	return "LLM judge: " + strings.Join(kinds, ", ")
}

// agentRuleAndJudgeSubject words a local rule match that the LLM judge also
// flagged ("matched: R:Title; judge-pii: ...") as "rule R: Title; LLM judge:
// personal data or credentials", or returns "" when either half is not one
// agentMatchedRules or agentJudgeSubject words. The mixed reason fell back to
// the redacted text with its raw labels (GAP-1824).
func agentRuleAndJudgeSubject(reason string) string {
	local, judge, found := strings.Cut(reason, "; judge-")
	if !found {
		return ""
	}
	rules := agentMatchedRules(local)
	judgeSubject := agentJudgeSubject("judge-" + judge)
	if rules == "" || judgeSubject == "" {
		return ""
	}
	return rules + "; " + judgeSubject
}

// agentBlockListSubject words a block-list reason for the agent ("tool Write
// is on the block list"), or returns "" for any other reason. The redacted
// reason read like a broken hook ("hook error: <redacted ...>") (GAP-1099).
func agentBlockListSubject(reason string) string {
	m := agentBlockListReasonPattern.FindStringSubmatch(reason)
	if m == nil {
		return ""
	}
	if m[1] == "tool" {
		return "tool " + m[2] + " is on the block list"
	}
	return "MCP server " + m[2] + " is on the block list"
}

// agentAssetPolicyKinds words the asset types of an asset-policy reason.
var agentAssetPolicyKinds = map[string]string{"mcp": "MCP server", "skill": "skill", "plugin": "plugin"}

// agentAssetPolicyKeys are the fields assetPolicyResponseReason emits.
var agentAssetPolicyKeys = []string{
	"reason_code", "source", "asset_type", "asset_name", "connector",
	"registry_status", "registry_configured", "surface", "retry_after_s", "scan_issue", "next_step",
}

// agentAssetPolicyValuePattern is the shape of a value an asset-policy reason
// may show the agent: the asset name the agent itself asked for, or an enum.
var agentAssetPolicyValuePattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$`)

// agentAssetPolicyNamePattern is the shape of an asset_name the agent may be
// shown: the plain shape, with letters, marks and digits of any script, so a
// denied skill named "epa-café" reads as a sentence like an ASCII one instead
// of the redacted key=value reason (GAP-0572). Spaces, quotes, controls and
// format characters still fail the match and stay redacted.
var agentAssetPolicyNamePattern = lazyregexp.New(`^[\p{L}\p{N}][\p{L}\p{M}\p{N}._:@/-]{0,127}$`)

// agentAssetPolicySpacedNamePattern is the shape of an asset_name with single
// spaces between plain words ("my server"): the agent shows it quoted. Quotes,
// controls, runs of spaces and other punctuation stay redacted (GAP-2350).
var agentAssetPolicySpacedNamePattern = lazyregexp.New(`^[\p{L}\p{N}][\p{L}\p{M}\p{N}._:@/-]*(?: [\p{L}\p{N}][\p{L}\p{M}\p{N}._:@/-]*){1,7}$`)

// Only the fixed runtime-disable template and known admission verdict kinds
// may become an agent sentence. Scanner errors and finding titles can contain
// untrusted text, so the subject names their category without copying them.
// The reason group has no length bound: it is never copied, and a scanner
// reason with a folder note or a long refusal passed the old 512 and 1000
// and was redacted whole (rel-1-0-6:GAP-0258).
var agentMCPAdmissionPattern = lazyregexp.New(`^mcp server "([A-Za-z0-9][A-Za-z0-9._:@/-]{0,127})" is disabled because its install admission rejected it \(([^\r\n]+)\); asset_policy\.mode does not apply to admission verdicts$`)
var agentMCPFindingPattern = lazyregexp.New(`^auto-block: watch detected (LOW|MEDIUM|HIGH|CRITICAL) findings \(scanner=[A-Za-z0-9._-]{1,64}\)(?:: [^\r\n]{1,512})?(?:; rescan retained block)?$`)

// mcpLauncherRefusalCause says, in fixed words, why a scan refused an MCP
// server's local launcher (scanner.MCPLauncherRefusal) and how to fix it.
const mcpLauncherRefusalCause = "is refused because a scan starts a local MCP server only as a package through the bare npx or uvx, " +
	"with a package argument and no code-running flag; start it with npx or uvx, or serve it over HTTP and use its URL, " +
	"or have the reviewed definition allowed"

// mcpLauncherRefusalVerdict is the verdict of an MCP server whose scan
// refused its local launcher: "the launcher node is refused because ...",
// a plain sentence. Only a bare launcher name the scanner's own refusal
// names (scanner.MCPRefusedLauncher) is taken from the scanner text, which
// can carry the server's command path and arguments.
func mcpLauncherRefusalVerdict(launcher string) string {
	if launcher != "" {
		return "the launcher " + launcher + " " + mcpLauncherRefusalCause
	}
	return "the launcher " + mcpLauncherRefusalCause
}

func agentMCPAdmissionSubject(reason string) string {
	m := agentMCPAdmissionPattern.FindStringSubmatch(reason)
	if m == nil {
		return ""
	}
	var verdict string
	launcher, launcherRefused := scanner.MCPRefusedLauncher(m[2])
	switch {
	case strings.HasPrefix(m[2], "scanner failure (fail-closed): ") && launcherRefused:
		// The scan refused the server's launcher: say so, and how to give it
		// a definition a scan starts, in fixed words. The agent saw only
		// "still scanning" or the bare failure kind, and retried a refusal
		// that never changes (rel-1-0-6:GAP-0258).
		verdict = mcpLauncherRefusalVerdict(launcher)
	case strings.HasPrefix(m[2], "scanner failure (fail-closed): ") && len(m[2]) > len("scanner failure (fail-closed): "):
		verdict = "scanner failure (fail-closed)"
	case agentMCPFindingPattern.MatchString(m[2]):
		verdict = "blocking scan findings"
	default:
		return ""
	}
	return "MCP server " + m[1] + " is disabled because its install admission rejected it (" + verdict + ")"
}

// reasonDisplayGOOS is the OS the reason is worded for; tests replace it.
var reasonDisplayGOOS = runtime.GOOS

// agentAssetPolicySubject words an asset-policy block reason
// (assetPolicyResponseReason: "ASSET-POLICY reason_code=... asset_name=...")
// for the agent ("MCP server github is not in the approved registry"), or
// returns "" for any other reason. The redacted key=value reason read like a
// broken hook and hid the server name (GAP-2423). Every field must be a known
// key with a plain value; anything else stays redacted.
func agentAssetPolicySubject(reason string) string {
	values, ok := agentAssetPolicyFields(reason)
	if !ok {
		return ""
	}
	kind, name := agentAssetPolicyKinds[values["asset_type"]], values["asset_name"]
	// A failed MCP admission scan is worded without a name the agent may not
	// be shown (mcpAdmissionAgentName); its cause and next step stay.
	if kind == "" || (name == "" && !agentMCPAdmissionFailedReason(values)) {
		return ""
	}
	switch values["reason_code"] {
	case "mcp-admission-pending":
		if values["asset_type"] == "mcp" {
			return kind + " " + name + " is not scanned yet; try the call again in " + agentMCPAdmissionRetryText(values)
		}
	case "mcp-admission-unavailable":
		return kind + " " + name + " admission is unavailable; try the call again in " + agentMCPAdmissionRetryText(values)
	case "mcp-admission-failed":
		if values["asset_type"] == "mcp" {
			return mcpAdmissionFailedText(name, values["scan_issue"], values["next_step"])
		}
		return kind + " " + name + " has a failed admission scan"
	case "mcp-definition-unproven":
		if values["asset_type"] == "mcp" {
			return mcpDefinitionUnprovenText(name)
		}
	case "not-in-approved-registry":
		return kind + " " + name + " is not in the approved registry"
	case "registry-required-but-empty":
		return kind + " " + name + " needs an approved registry, and none is configured"
	case "default-deny":
		return kind + " " + name + " is denied by the default asset policy"
	case "admin-deny":
		return kind + " " + name + " is denied by asset policy"
	case "plugin-owner-unknown":
		// The owner of a plugin MCP server the registry could not prove is
		// unknown: never name a plugin read off the server name as the
		// owner (rel-1-0-6:GAP-0293).
		if values["asset_type"] == "plugin" {
			return "the plugin that owns this MCP server is unknown, and a plugin it can belong to is refused by security policy"
		}
	case "install-block":
		if values["asset_type"] == "plugin" {
			return kind + " " + name + " was blocked by install admission"
		}
	case "skill-links-unproven":
		// The call was refused for a path it names, not for a skill: say
		// what could not be read and why, not the audit record
		// (rel-1-0-10:GAP-2356). Secure Client never reaches this function.
		if values["asset_type"] == "skill" {
			return "a path in this call could not be placed (a network share did not answer in time, or a drive-relative path names another drive), " +
				"so it cannot be shown not to lead into a skill folder that security policy holds or denies"
		}
	case "skill-links-truncated":
		if values["asset_type"] == "skill" {
			return "this call reaches more skill folders through links than are read, so a skill folder that security policy holds or denies " +
				"cannot be ruled out; name fewer skill folders in one call"
		}
	case "runtime-disable":
		// A disabled or quarantined asset: say so in words, not with the
		// registry fields of the record (GAP-0362).
		if values["asset_type"] == "skill" {
			// A standard user of a standalone enterprise Windows computer
			// has no `defenseclaw skill info`: the managed install ships no
			// per-user CLI there, and the managed state is administrator
			// only (GAP-0758). Secure Client (managedEnterpriseActive)
			// never reaches this function: agentVerdictReason and
			// notificationDisplayReason keep its pinned wording.
			if standaloneEnterpriseActive.Load() && reasonDisplayGOOS == "windows" {
				return "skill " + name + " is disabled by security policy; your administrator can tell you why"
			}
			return "skill " + name + " is disabled by security policy; `defenseclaw skill info " + name + "` shows why"
		}
		return kind + " " + name + " is disabled by security policy"
	}
	return ""
}

// agentAssetPolicyFields are the fields of an asset-policy reason
// (assetPolicyResponseReason), when every field is a known key with a plain
// value; anything else stays redacted.
func agentAssetPolicyFields(reason string) (map[string]string, bool) {
	// A name with spaces is quoted (assetPolicyResponseReason): take it out
	// first, check it, and show it quoted in the sentence (GAP-2350).
	spacedName := ""
	const nameKey = " asset_name=\""
	if i := strings.Index(reason, nameKey); i >= 0 {
		quoted, err := strconv.QuotedPrefix(reason[i+len(" asset_name="):])
		if err != nil {
			return nil, false
		}
		raw, err := strconv.Unquote(quoted)
		// Only the plain quoted form: an escape (\x20) would show a name
		// that is not the asset's.
		if err != nil || quoted != `"`+raw+`"` || !agentAssetPolicySpacedNamePattern.MatchString(raw) || len(raw) > 64 {
			return nil, false
		}
		spacedName = `"` + raw + `"`
		reason = reason[:i] + " asset_name=x" + reason[i+len(" asset_name=")+len(quoted):]
	}
	fields := strings.Split(reason, " ")
	if len(fields) < 2 || fields[0] != "ASSET-POLICY" {
		return nil, false
	}
	values := make(map[string]string, len(fields)-1)
	for _, field := range fields[1:] {
		key, value, ok := strings.Cut(field, "=")
		pattern := agentAssetPolicyValuePattern
		if key == "asset_name" {
			pattern = agentAssetPolicyNamePattern
		}
		if !ok || !slices.Contains(agentAssetPolicyKeys, key) || !pattern.MatchString(value) {
			return nil, false
		}
		values[key] = value
	}
	if spacedName != "" {
		// Other reasons (an MCP admission, a definition that cannot be
		// proven) keep a spaced name redacted, as before.
		if values["asset_name"] != "x" || values["reason_code"] != "admin-deny" {
			return nil, false
		}
		values["asset_name"] = spacedName
	}
	return values, true
}

// agentMCPAdmissionPendingSentence words the refusal of a tool call to an MCP
// server whose install admission has not finished (GAP-0112) as a wait with
// a retry estimate from the watcher.
// The block sentence says the opposite ("Do not retry it"), and the raw
// key=value reason read like a registry error (GAP-0210). "" for any other
// reason.
func agentMCPAdmissionPendingSentence(reason string) string {
	values, ok := agentAssetPolicyFields(reason)
	if !ok || values["asset_type"] != "mcp" || values["asset_name"] == "" {
		return ""
	}
	if values["reason_code"] == "mcp-admission-unavailable" {
		return "DefenseClaw could not read admission for MCP server " + values["asset_name"] + ", so its tools are blocked. " +
			"Try the same call again in " + agentMCPAdmissionRetryText(values) + "."
	}
	if values["reason_code"] != "mcp-admission-pending" {
		return ""
	}
	return "DefenseClaw is still scanning the new MCP server " + values["asset_name"] + "; retry in " + agentMCPAdmissionRetryText(values) +
		". Its tools stay blocked until the scan finishes. If the scan rejects the server, its calls stay blocked."
}

func agentMCPAdmissionRetryText(values map[string]string) string {
	if seconds, err := strconv.Atoi(values["retry_after_s"]); err == nil && seconds >= 1 && seconds <= 300 {
		return fmt.Sprintf("about %d s", seconds)
	}
	return "about a minute"
}

func agentMCPAdmissionAllowedSentence(reason string) string {
	values, ok := agentAssetPolicyFields(reason)
	if !ok || values["asset_type"] != "mcp" || (values["asset_name"] == "" && !agentMCPAdmissionFailedReason(values)) {
		return ""
	}
	switch values["reason_code"] {
	case "mcp-admission-pending":
		return "DefenseClaw is still scanning MCP server " + values["asset_name"] + ". This call is allowed while admission is pending."
	case "mcp-admission-unavailable":
		return "DefenseClaw could not read admission for MCP server " + values["asset_name"] + ". This call is allowed with a warning."
	case "mcp-admission-failed":
		return mcpAdmissionAllowedWarning(values["asset_name"], values["scan_issue"], values["next_step"])
	case "mcp-definition-unproven":
		return "DefenseClaw cannot prove which definition MCP server " + values["asset_name"] + " runs. This call is allowed with a warning; " +
			mcpDefinitionUnprovenStep + "."
	}
	return ""
}

// agentMCPAdmissionFailedReason reports the fields of a failed MCP admission
// scan, whose reason can omit the server name.
func agentMCPAdmissionFailedReason(values map[string]string) bool {
	return values["asset_type"] == "mcp" && values["reason_code"] == "mcp-admission-failed"
}

// A project skill awaiting its first scan is a temporary refusal, so name
// the scan step instead of the generic permanent-block or registry wording.
func agentProjectSkillPendingSentence(reason string) string {
	values, ok := agentAssetPolicyFields(reason)
	if !ok || values["reason_code"] != "project-skill-pending" || values["asset_type"] != "skill" || values["asset_name"] == "" {
		return ""
	}
	prefix := "DefenseClaw has not scanned project skill " + values["asset_name"] + " yet, so it is blocked. "
	if standaloneEnterpriseActive.Load() {
		if reasonDisplayGOOS == "windows" {
			return prefix + "Wait for the managed skill watcher to scan it, or ask your administrator to review the scan; then retry the skill."
		}
		// The gateway is not on the PATH: name it by its absolute path.
		return prefix + "Ask your administrator to run `" + managed.StandaloneGatewayPath(reasonDisplayGOOS) + " scan skill PATH` for its folder; then retry the skill."
	}
	return prefix + "Run `defenseclaw skill scan --path PATH` for its folder; then retry the skill."
}

// agentOrderedRulePrefix starts the note an ordered tool-call chain match
// appends to a reason (agent_hook_chain.go).
const agentOrderedRulePrefix = "matched ordered safety rule: "

// The notes a human-approval fallback appends to a confirm it turns into a
// block (inspect.go). The rule that asked for the confirmation still
// decided.
const (
	approvalUnsupportedNote      = "human approval unsupported on this connector surface; failing closed"
	approvalNativeOpenClawNote   = "human approval requires native OpenClaw approval; failing closed"
	obfuscatedFindingLabelSuffix = " (obfuscated)"
)

// activeRulePackLabel reports whether id and title are a rule of a loaded
// rule pack (the global generation or a connector's). That title is the
// pack author's static text, which the agent may show, unlike a scanner's
// title, which can carry matched text.
func activeRulePackLabel(id, title string) bool {
	id = strings.ToUpper(strings.TrimSpace(id))
	title = strings.TrimSpace(strings.TrimSuffix(title, obfuscatedFindingLabelSuffix))
	if id == "" || title == "" {
		return false
	}
	ensureDefaultRuleGeneration()
	ruleCategoriesMu.RLock()
	defer ruleCategoriesMu.RUnlock()
	if allRuleGeneration != nil {
		if _, ok := allRuleGeneration.ruleIdentityTitles[id][title]; ok {
			return true
		}
	}
	for _, generation := range connectorRuleGenerations {
		if generation == nil {
			continue
		}
		if _, ok := generation.ruleIdentityTitles[id][title]; ok {
			return true
		}
	}
	return false
}

// agentMatchedRules names the rules of a "matched: <rule-id>:<title>, ..."
// reason, and of any ordered-chain note appended to it: "rule ID" or
// "rules ID1, ID2". A title from the compiled-in catalog or from a loaded
// rule pack is kept ("rule ID: Title"); any other title (a scanner's, which
// can carry matched text) is left to the audit record. It returns "" for any
// other reason, and for a reason that also carries another verdict's text
// (an AI Defense or judge reason merged after the local match): naming only
// the local rule would drop the reason that decided.
func agentMatchedRules(reason string) string {
	return agentMatchedRuleSubject(reason, true)
}

func agentMatchedRuleSubject(reason string, includeTitles bool) string {
	for _, note := range []string{approvalUnsupportedNote, approvalNativeOpenClawNote} {
		reason = strings.ReplaceAll(reason, "; "+note, "")
	}
	var items []string
	seen := make(map[string]bool)
	add := func(id, item string) {
		if len(items) == 5 || seen[id] || !agentRuleIDPattern.MatchString(id) {
			return
		}
		seen[id] = true
		items = append(items, item)
	}
	for i, part := range strings.Split(reason, "; ") {
		switch {
		case i == 0 && strings.HasPrefix(part, builtInMatchReasonPrefix):
			for _, label := range splitMatchLabels(strings.TrimPrefix(part, builtInMatchReasonPrefix)) {
				id, title, found := strings.Cut(label, ":")
				if !found {
					continue
				}
				item := id
				if includeTitles && (trustedBuiltInFindingLabel(label) || activeRulePackLabel(id, title)) {
					item = id + ": " + title
				}
				add(id, item)
			}
		case strings.HasPrefix(part, agentOrderedRulePrefix):
			for _, id := range strings.Split(strings.TrimPrefix(part, agentOrderedRulePrefix), ", ") {
				add(id, id)
			}
		default:
			return ""
		}
	}
	switch len(items) {
	case 0:
		return ""
	case 1:
		return "rule " + items[0]
	}
	return "rules " + strings.Join(items, ", ")
}

// agentConfirmUnavailableReason words the block the standalone enterprise
// profile makes of a confirmation the agent cannot ask for
// (confirmWithoutAskAgent), so the user learns that the rule wanted their
// approval instead of reading an ordinary block. It names the rules where
// agentVerdictReason would, and keeps the display reason otherwise.
func agentConfirmUnavailableReason(agent, sourceReason, displayReason string, policy redaction.SinkPolicy) string {
	detail := displayReason
	if agentVerdictReason("confirm", sourceReason, displayReason, policy) != displayReason {
		detail = agentMatchedRules(sourceReason)
	}
	if detail != "" {
		detail = " (" + detail + ")"
	}
	return "DefenseClaw blocked this action: your organization's policy needs your confirmation for it" + detail +
		", and " + agent + " cannot ask for it. Contact your administrator if you need it allowed."
}

// unclearedReadNotePrefix starts the one sentence a block keeps from the
// source reason on every agent surface: why the secret-read chain refused
// the egress of a connector whose results can't be tied to their calls
// (substrate-1 GAP-0338). It is DefenseClaw's own text around a connector
// name.
const unclearedReadNotePrefix = "The credentials read could not be cleared: no result correlation for "

// unclearedReadConnector is the connector name the note may carry.
var unclearedReadConnector = lazyregexp.New(`^[a-z][a-z0-9-]{0,31}$`)

// unclearedReadNote is the note sentence in reason, or "".
func unclearedReadNote(reason string) string {
	_, rest, ok := strings.Cut(reason, unclearedReadNotePrefix)
	if !ok {
		return ""
	}
	name, _, ok := strings.Cut(rest, ".")
	if !ok || !unclearedReadConnector.MatchString(name) {
		return ""
	}
	return unclearedReadNotePrefix + name + "."
}

// withUnclearedReadNote adds the note of sourceReason to reason once.
func withUnclearedReadNote(reason, sourceReason string) string {
	note := unclearedReadNote(sourceReason)
	if note == "" || strings.Contains(reason, note) {
		return reason
	}
	return strings.TrimSpace(reason + " " + note)
}
