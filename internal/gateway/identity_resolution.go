// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// Identity resolution and the one profile selection rule.
//
// resolveIdentity says, for one request, which account incarnation it comes
// from and how each fact that can decide its guardrail profile is known:
// the account (which account holds the verified uid or SID, its name,
// domain and UPN), its groups, and the request agent's ownership of a
// pre-1.0.4 agents entry. Each fact is proven, unknown or failed
// (proofStatus). selectProfile then applies one rule (record, never infer):
//
//   - Every assignment is evaluated against the facts as yes, no or maybe:
//     maybe when a fact it needs is not proven in this pass (absent,
//     incomplete, timed out, a provider error anywhere in the NSS, SSSD,
//     LDAP, winbind or Windows token chain, an ambiguous name or uid, a
//     pre-1.0.4 agents entry the upgrade did not bind, a group fact newer
//     than the last macOS account listing).
//   - A maybe changes nothing when the profile selected by proven
//     assignments covers its profile on the request's path, or when no
//     assignment is proven and its profile enforces equivalently to the
//     default on a concrete hook, inspect or proxy request. A selection
//     without a single request path needs proof to name a different profile.
//     Otherwise the request is refused, naming the facts those maybes need
//     (profileDecision.Refused); Name is then the strictest combination of
//     default_profile and every profile that matches or could match, for
//     the administrator's explain, and authorizes nothing.
//   - Else the profiles of the yes assignments apply, or default_profile
//     when none matches: the one that enforces at least what each of the
//     others does (profileCovers), otherwise their meet, the strictest
//     combination field by field (guardrail_profile_meet.go).
//
// This replaces the earlier special cases (matchWithFailedLookup,
// matchWithUnknownGroups, matchWithUnconfirmedGroups, and the legacy agent
// layering of matchAgent).

// proofStatus is how one identity fact is known in this pass.
type proofStatus string

const (
	// proofProven: the fact was proven in this pass, or by facts the
	// identity cache holds within their TTL (hooks and explain apply the
	// same cached facts during an outage).
	proofProven proofStatus = "proven"
	// proofUnknown: the fact is not known (a lookup that has not answered,
	// timed out, or left the fact out).
	proofUnknown proofStatus = "unknown"
	// proofFailed: the lookup answered, and its answer disproves a single
	// account (a uid more than one account holds, a name that does not
	// match).
	proofFailed proofStatus = "failed"
)

// identityIncarnation names one account incarnation: the verified uid or
// SID, the account that holds it, and a token that changes when the account
// is recreated under the same uid and name (the SSSD or AD account SID, a
// macOS account's local node record; a Windows SID is its own token).
// Caches of proven decisions are keyed by the whole incarnation (key),
// never by a bare uid or a spelling. An account no such token names (a
// local Linux account, an LDAP or winbind account, a macOS directory
// account with no local record) has no key: its uid, name and domain are
// the same for an account deleted and created again, so nothing proven is
// kept for it. The UPN is a fact of the incarnation, not part of its key.
type identityIncarnation struct {
	Kind, ID          string
	Name, Domain, UPN string
	Token             string
}

// key is the incarnation's cache key, or "" when the account that holds
// the ID is not proven.
func (i identityIncarnation) key() string {
	if i.ID == "" || i.Token == "" {
		return ""
	}
	return strings.Join([]string{i.Kind, strings.ToLower(i.ID), strings.ToLower(i.Token),
		strings.ToLower(i.Name), strings.ToLower(i.Domain)}, "\x00")
}

// identityResolution is resolveIdentity's answer for one request.
type identityResolution struct {
	Incarnation identityIncarnation
	Account     proofStatus
	// UPN is the account's UPN, which a guardian-backed gateway takes from
	// the guardian's identity record: unknown while that record has not
	// given it (awaitingSpoolUPN).
	UPN    proofStatus
	Groups proofStatus
	Agent  proofStatus
	// unconfirmedGroups are the gids whose names no NSS group service could
	// give or prove absent; the account is in them (initgroups proved it).
	unconfirmedGroups []string
	// agentUnresolved reports the agents entries (lower case) that may be
	// the request agent's 1.0.3 identity; nil when none may.
	agentUnresolved func(entry string) bool
	// agentOwned reports the agents entries (lower case) the 1.0.3 bridge
	// proves are the request agent's own 1.0.3 identity
	// (profileAgentBridge): they match as the agent's identity does.
	agentOwned func(entry string) bool
}

// proven reports whether every fact is proven.
func (r identityResolution) proven() bool {
	return r.Account == proofProven && r.UPN == proofProven && r.Groups == proofProven && r.Agent == proofProven
}

// resolveIdentity computes the identity facts of a verified subject and
// their proof status. agentUnresolved is the bridge's answer for the
// request agent (profileAgent). An unverified request (no subject) names no
// account and no facts; only connector-only assignments can select it.
func resolveIdentity(subject *profileSubject, agentUnresolved func(string) bool) identityResolution {
	res := identityResolution{Account: proofProven, UPN: proofProven, Groups: proofProven, Agent: proofProven, agentUnresolved: agentUnresolved}
	if agentUnresolved != nil {
		res.Agent = proofUnknown
	}
	if subject == nil {
		return res
	}
	res.Incarnation = identityIncarnation{Kind: subject.IDKind, ID: subject.UserID}
	switch {
	case subject.LookupFailed:
		// The account that holds the uid, its names and its groups are not
		// known: the lookup failed, ran over its budget, found the uid held
		// by more than one account, or lacked a proof (an uncheckable
		// directory, an offline domain behind a live responder).
		res.Account, res.UPN, res.Groups = proofUnknown, proofUnknown, proofUnknown
		if subject.LookupError != "" && strings.Contains(subject.LookupError, "more than one account") {
			res.Account = proofFailed
		}
	default:
		if subject.upnUnproven {
			res.UPN = proofUnknown
		}
		if subject.holderUnproven {
			// The groups are the account's own (its process credentials);
			// which account holds the uid, its names and UPN, are not
			// known (GAP-0653).
			res.Account, res.UPN = proofUnknown, proofUnknown
		}
		if subject.GroupsUnknown {
			res.Groups = proofUnknown
		} else if len(subject.unconfirmedGroups) > 0 {
			res.Groups = proofUnknown
			res.unconfirmedGroups = subject.unconfirmedGroups
		}
	}
	if res.Account == proofProven {
		res.Incarnation.Name, res.Incarnation.Domain, res.Incarnation.UPN = subject.UserName, subject.Domain, subject.UPN
		res.Incarnation.Token = subject.accountToken
		if res.Incarnation.Token == "" && subject.IDKind == useridentity.KindWindowsSID {
			res.Incarnation.Token = subject.UserID
		}
	}
	return res
}

// matchState is how an assignment holds for a request.
type matchState int

const (
	matchNo matchState = iota
	matchMaybe
	matchYes
)

// assignmentState evaluates m for the request: yes when the proven facts
// satisfy every key, no when a proven fact rules a key out, and maybe when
// a key depends on a fact that is not proven. reason and group are the
// match reason of a yes, as assignmentMatches gives them; needs names the
// unproven facts a maybe depends on, as <fact>:<proofStatus> (upn:unknown).
func (set *guardrailProfileSet) assignmentState(m config.ProfileMatch, subject *profileSubject, res identityResolution,
	verified bool, connectorName, agent string) (state matchState, reason, group string, needs []string) {
	if !verified || subject == nil {
		if reason, group, ok := assignmentMatches(m, subject, &subjectGroups{}, false, connectorName, agent); ok {
			return matchYes, reason, group, nil
		}
		return matchNo, "", "", nil
	}
	workload := false
	if applies, selects := workloadSelects(m, subject); applies {
		if !selects {
			return matchNo, "", "", nil
		}
		workload = true
		if m.Empty() {
			return matchYes, profileMatchUser, "", nil
		}
	} else if m.Empty() {
		return matchNo, "", "", nil
	}
	state = matchYes
	lower := func(next matchState) {
		if next < state {
			state = next
		}
	}
	need := func(fact string) {
		if !slices.Contains(needs, fact) {
			needs = append(needs, fact)
		}
	}
	if len(m.Connectors) > 0 {
		if connectorName == "" || !anyMatches(m.Connectors, func(v string) bool { return config.NormalizeConnectorName(v) == connectorName }) {
			return matchNo, "", "", nil
		}
		reason = profileMatchConnector
	}
	if len(m.Groups) > 0 {
		groupState, matched := set.groupsState(m.Groups, subject, res)
		if groupState == matchNo {
			return matchNo, "", "", nil
		}
		lower(groupState)
		switch {
		case groupState == matchYes:
			reason, group = profileMatchGroup, matched
		case res.Groups == proofProven:
			// The account's groups are proven; an assignment group name's
			// SID is not (groupsState, GAP-0487).
			need(factAssignmentGroupSID)
		default:
			need("groups:" + string(res.Groups))
		}
	}
	if len(m.Users) > 0 {
		userState, userNeed := matchNo, ""
		for _, entry := range m.Users {
			entry = strings.TrimSpace(entry)
			switch {
			case useridentity.KindForID(entry) != "":
				// A uid or SID entry compares with the kernel-verified ID,
				// which is always proven.
				if useridentity.EqualFold(entry, subject.UserID) {
					userState = matchYes
				}
			case res.Account == proofProven:
				if ambiguousBareUserEntry(subject, entry) && set.refusesAmbiguousShortNames(connectorName) {
					// Only the strict policy tier refuses a bare entry that
					// may name accounts in more than one trusted domain; the
					// default and permissive tiers match it as before, and
					// explain, status and verify warn and name the accounts
					// (GAP-0725).
					userState, userNeed = max(userState, matchMaybe), "account:ambiguous_short_name"
				} else if userEntryMatches(subject, entry) {
					userState = matchYes
				} else if res.UPN != proofProven && strings.ContainsAny(entry, `@\`) && !strings.HasPrefix(entry, `.\`) {
					// A UPN or DOMAIN\name entry may name the account
					// through the UPN the guardian has not given yet. A
					// .\name entry names a local account, never a UPN.
					userState, userNeed = max(userState, matchMaybe), "upn:"+string(res.UPN)
				}
			default:
				// Any name, UPN or principal may be the unproven account's.
				userState, userNeed = max(userState, matchMaybe), "account:"+string(res.Account)
			}
			if userState == matchYes {
				break
			}
		}
		if userState == matchNo {
			return matchNo, "", "", nil
		}
		lower(userState)
		if userState == matchYes {
			reason, group = profileMatchUser, ""
		} else {
			need(userNeed)
		}
	}
	if len(m.Agents) > 0 {
		agentState := matchNo
		if anyMatches(m.Agents, func(v string) bool {
			return agentEntryMatches(v, agent) || (res.agentOwned != nil && res.agentOwned(strings.ToLower(strings.TrimSpace(v))))
		}) {
			agentState = matchYes
		} else if res.agentUnresolved != nil &&
			anyMatches(m.Agents, func(v string) bool { return res.agentUnresolved(strings.ToLower(strings.TrimSpace(v))) }) {
			agentState = matchMaybe
		}
		if agentState == matchNo {
			return matchNo, "", "", nil
		}
		lower(agentState)
		if agentState == matchYes {
			reason, group = profileMatchAgent, ""
		} else {
			need("agent:" + string(res.Agent))
		}
	}
	if state != matchYes {
		return state, "", "", needs
	}
	if workload && reason == "" {
		reason = profileMatchUser
	}
	return matchYes, reason, group, nil
}

// refusesAmbiguousShortNames reports whether connectorName's guardrail rule
// pack in the base configuration is the strict policy tier
// (config.HookPolicyTierForConnector), the only tier in which a bare users
// entry that may name accounts of more than one trusted domain is refused
// instead of matched (GAP-0725). It is asked only for such an entry.
func (set *guardrailProfileSet) refusesAmbiguousShortNames(connectorName string) bool {
	return set != nil && set.base != nil && set.base.HookPolicyTierForConnector(connectorName) == config.HookPolicyTierStrict
}

// factAssignmentGroupSID is the unproven fact of an assignment group name
// whose Windows SID lookup has not answered.
const factAssignmentGroupSID = "assignment_group_sid:unknown"

// groupsState evaluates a groups key. Proven groups decide it. Unknown
// groups make every entry a maybe. With some gids unconfirmed, a proven
// group still matches; otherwise a numeric entry may name an unconfirmed
// gid without a name, and any group name may be the name of one.
func (set *guardrailProfileSet) groupsState(entries []string, subject *profileSubject, res identityResolution) (matchState, string) {
	proven := subject.Groups
	if len(res.unconfirmedGroups) > 0 {
		proven = slices.DeleteFunc(slices.Clone(subject.Groups), func(group string) bool {
			return slices.Contains(res.unconfirmedGroups, strings.TrimSpace(group))
		})
	}
	if res.Groups == proofProven || len(res.unconfirmedGroups) > 0 {
		groups := &subjectGroups{list: proven, sids: set.groupSIDs, domains: groupDomainsOf(subject),
			accountSID: subject.UserID, literalGroupSIDs: subject.literalGroupSIDs}
		for _, want := range entries {
			if groups.has(want) {
				return matchYes, strings.TrimSpace(want)
			}
		}
		if res.Groups == proofProven {
			// A group name whose SID a Windows lookup has not given yet (in
			// flight, or failed for a reason other than "no such group")
			// may be one of the token's groups (GAP-0487).
			if set.groupSIDs.unresolvedAny(entries) {
				return matchMaybe, ""
			}
			return matchNo, ""
		}
	}
	if len(res.unconfirmedGroups) > 0 {
		for _, want := range entries {
			want = strings.TrimSpace(want)
			if want == "" {
				continue
			}
			if strings.Trim(want, "0123456789") == "" {
				if slices.Contains(res.unconfirmedGroups, want) {
					return matchMaybe, ""
				}
				continue
			}
			return matchMaybe, ""
		}
		return matchNo, ""
	}
	if slices.ContainsFunc(entries, func(want string) bool { return strings.TrimSpace(want) != "" }) {
		return matchMaybe, ""
	}
	return matchNo, ""
}

// selectProfile is the one profile selection rule (see the top of this
// file) for subject, verified by source, on connectorName for agent, for a
// request on path (profilePathAny when it has no single one).
func (set *guardrailProfileSet) selectProfile(subject *profileSubject, res identityResolution, source, connectorName string, scans []string, path profilePath, agent string) profileDecision {
	scans = set.scanScopes(connectorName, scans)
	verified := subject != nil && source != ""
	var yes []profileHit
	var maybe []string
	var maybeNeeds [][]string
	for i, assignment := range set.assignments {
		state, reason, group, needs := set.assignmentState(assignment.Match, subject, res, verified, connectorName, agent)
		switch state {
		case matchYes:
			yes = append(yes, profileHit{index: i + 1, profile: strings.TrimSpace(assignment.Profile), reason: reason, group: group})
		case matchMaybe:
			maybe = append(maybe, strings.TrimSpace(assignment.Profile))
			maybeNeeds = append(maybeNeeds, needs)
		}
	}
	if set.priority {
		return set.selectByPriority(subject, res, source, connectorName, scans, path, agent, verified, yes, maybe, maybeNeeds)
	}
	definite := func(name string) (profileDecision, bool) {
		for _, h := range yes {
			if h.profile == name {
				decision := set.decision(h.profile, h.reason, h.group, source)
				decision.Assignment = h.index
				return decision, true
			}
		}
		return profileDecision{}, false
	}
	// An assignment that may apply changes nothing when the profile selected
	// by proven assignments already covers it on the request's path. Without
	// a proven assignment, the default is only a fallback: on a concrete
	// request path the two profiles must enforce equivalently so an unproven
	// weaker assignment cannot silently replace a stronger default. A
	// pathless selection still needs proof before naming a different profile.
	proven := set.defaultProfile
	provenSingle := true
	var provenMembers []string
	if len(yes) > 0 {
		matched := make([]string, 0, len(yes))
		for _, h := range yes {
			matched = append(matched, h.profile)
		}
		provenMembers = compactProfiles(matched)
		proven, provenSingle = set.meetOf(provenMembers, scans)
	}
	provenDecision := func() profileDecision {
		decision, ok := definite(proven)
		if !ok || !provenSingle {
			// Overlapping proven assignments keep their combined policy.
			decision = set.decision(proven, yes[0].reason, yes[0].group, source)
			decision.Assignment = yes[0].index
			decision.Candidates = provenMembers
		}
		if len(provenMembers) > 1 {
			decision.provenMembers = provenMembers
		}
		return decision
	}
	var needed []string
	var uncoveredMaybe []string
	for i, name := range maybe {
		if set.provenProfileCovers(proven, name, scans, path) &&
			(len(yes) > 0 || name == proven ||
				(path != profilePathAny && set.provenProfileCovers(name, proven, scans, path))) {
			continue
		}
		uncoveredMaybe = append(uncoveredMaybe, name)
		for _, fact := range maybeNeeds[i] {
			if !slices.Contains(needed, fact) {
				needed = append(needed, fact)
			}
		}
	}
	// A per-user gateway can prove its process groups while only root can
	// confirm that SSSD has no second holder of its uid. When this is the
	// sole missing fact and the unproven profile differs only in its block
	// threshold, the OSS default and permissive tiers use the profile selected
	// by proven assignments on hook decisions and pathless explanations when
	// every represented connector has an eligible tier. An inspection takes
	// the same fallback when the proven profile already enforces on it, so
	// only the threshold differs (an inspection refused here refused every
	// prompt of the account, GAP-0732); a profile that would start enforcing
	// there still needs account proof. A different sandbox, rule pack or
	// approval control also needs it. Strict and managed installs keep their
	// proof requirement.
	if set.holderFallbackApplies(subject, verified, needed, scans, path, proven, uncoveredMaybe) {
		decision := set.decision(proven, profileMatchDefaultLookupFailed, "", source)
		if len(yes) > 0 {
			decision = provenDecision()
		}
		decision.Unproven = []string{"account:unknown"}
		decision.holderFallback = true
		return decision
	}
	if !verified || len(needed) == 0 {
		// No assignment depends on a fact that is not proven: the profiles
		// of the matching assignments, or the default.
		var decision profileDecision
		if len(yes) == 0 {
			reason := profileMatchDefault
			switch {
			case !verified:
				reason = profileMatchDefaultUnverified
			case subject.LookupFailed || subject.GroupsUnknown:
				// The default, with facts this pass did not prove: no
				// assignment depends on them, but the lookup failed.
				reason = profileMatchDefaultLookupFailed
			}
			decision = set.decision(set.defaultProfile, reason, "", source)
		} else {
			decision = provenDecision()
		}
		if verified && res.proven() {
			set.provenProfiles.note(res.Incarnation, decision.Name)
		}
		return decision
	}
	// An assignment may or may not apply: default_profile (the configured
	// fallback, tried first, so an outage reports it when it is as strict as
	// any other), every profile that matches or could match, and the last
	// profile proven for this incarnation; the one that covers the others,
	// else their meet.
	candidates := []string{set.defaultProfile}
	for _, h := range yes {
		candidates = append(candidates, h.profile)
	}
	candidates = append(candidates, maybe...)
	if last, ok := set.provenProfiles.get(res.Incarnation, res.Account == proofProven); ok {
		candidates = append(candidates, last)
	}
	candidates = meetMembers(candidates)
	name, single := set.meetOf(candidates, scans)
	decision, ok := definite(name)
	if !ok || !single {
		// A profile the proven facts select keeps its reason when it covers
		// the others; any other is the unproven fallback.
		decision = set.decision(name, profileMatchDefaultLookupFailed, "", source)
	}
	decision.Unproven = orderedFacts(needed)
	decision.Candidates = candidates
	decision.Refused = set.identityUncertaintyReason(subject, decision.Unproven, connectorName, agent)
	return decision
}

// holderFallbackApplies is the OSS unconfirmed-holder rule of selectProfile:
// a per-user gateway proved the account's groups but only root can confirm
// that no second account holds its uid. When that is the sole missing fact,
// the install is not managed, no scanned connector runs the strict tier,
// an inspection already enforces under the proven profile, and the possible
// profiles only tighten the hook threshold, the proven selection applies.
func (set *guardrailProfileSet) holderFallbackApplies(subject *profileSubject, verified bool, needed, scans []string, path profilePath, proven string, uncertain []string) bool {
	return verified && subject.holderUnproven && !subject.LookupFailed &&
		slices.Equal(needed, []string{"account:unknown"}) &&
		set.base != nil && !managed.IsManagedEnterprise(set.base.DeploymentMode) &&
		!slices.ContainsFunc(scans, func(name string) bool {
			return set.base.HookPolicyTierForConnector(name) == config.HookPolicyTierStrict
		}) &&
		(path != profilePathInspect || set.provenEnforcesInspection(proven, scans)) &&
		set.unconfirmedHolderOnlyTightensHook(uncertain, proven, scans)
}

// provenEnforcesInspection reports whether the selected profile blocks on the
// inspect path of every connector in scans, so an unconfirmed account can only
// lower the severity that blocks there.
func (set *guardrailProfileSet) provenEnforcesInspection(proven string, scans []string) bool {
	cfg := set.profilePathConfig(proven, profilePathInspect)
	return cfg != nil && len(scans) > 0 && !slices.ContainsFunc(scans, func(name string) bool {
		return !configBlocksOn(cfg, name, profilePathInspect)
	})
}

// unconfirmedHolderOnlyTightensHook allows the OSS proven selection when an
// unconfirmed named account could select a stricter hook threshold but no
// different rule pack, sandbox floor, or approval control.
func (set *guardrailProfileSet) unconfirmedHolderOnlyTightensHook(names []string, proven string, scans []string) bool {
	if len(names) == 0 || len(scans) == 0 {
		return false
	}
	selected := set.profileConfig(proven)
	for _, name := range names {
		possible := set.profileConfig(name)
		if selected == nil || possible == nil || !reflect.DeepEqual(set.profileSandbox(name), set.profileSandbox(proven)) {
			return false
		}
		for _, connectorName := range scans {
			if !set.profileStricter(name, proven, connectorName) ||
				!set.scansRulePacksOf(proven, name, connectorName, profilePathAny) ||
				!set.scansRulePacksOf(name, proven, connectorName, profilePathAny) ||
				!hiltCovers(hiltEnabledForConfig(selected, connectorName), hiltMinRankForConfig(selected, connectorName),
					hiltEnabledForConfig(possible, connectorName), hiltMinRankForConfig(possible, connectorName)) ||
				!hiltCovers(hiltEnabled(&selected.Guardrail, connectorName), hiltMinRank(&selected.Guardrail, connectorName),
					hiltEnabled(&possible.Guardrail, connectorName), hiltMinRank(&possible.Guardrail, connectorName)) {
				return false
			}
		}
	}
	return true
}

// orderedFacts is facts in a fixed order: account, upn, groups, the
// assignment group SID, agent.
func orderedFacts(facts []string) []string {
	rank := func(fact string) int {
		for i, prefix := range []string{"account:", "upn:", "groups:", factAssignmentGroupSID, "agent:"} {
			if strings.HasPrefix(fact, prefix) {
				return i
			}
		}
		return 5
	}
	out := slices.Clone(facts)
	slices.SortStableFunc(out, func(a, b string) int { return rank(a) - rank(b) })
	return out
}

// identityUncertaintyReason names each missing fact without naming a group,
// another account or a candidate profile. The same text is used by hooks,
// inspect, ACP, proxy, sandbox and the administrator's explain response.
func (set *guardrailProfileSet) identityUncertaintyReason(subject *profileSubject, facts []string, connectorName, agent string) string {
	why := make([]string, 0, len(facts))
	for _, fact := range facts {
		why = append(why, identityFactClause(fact))
	}
	if subject != nil && subject.tokenGroupsCause != "" {
		why = append(why, subject.tokenGroupsCause)
	}
	command := set.profileExplainCommand(subject, connectorName, agent, slices.Contains(facts, "agent:unknown"))
	// The hint follows the command as printed: a command without the
	// placeholder (the OSS profile list of an account without a verified ID,
	// a built-in connector) has nothing to substitute.
	hint := ""
	if strings.Contains(command, " --connector "+profileConnectorPlaceholder) {
		hint = identityRefusalConnectorHint
	}
	return issueIdentityRefusal(identityRefusalPrefix + strings.Join(why, "; ") +
		"; run `" + command + "`" + set.profileExplainPrompt() + identityRefusalTail + hint)
}

// explainOnRequestPaths is explain's decision for connectorName's requests:
// decide on any path and on each concrete hook and inspect path. A request
// decides on its own path, where a possible assignment with equivalent
// enforcement changes nothing (GAP-1685). One concrete path refusing names
// that path; a pathless refusal with neither concrete path refusing names
// the sandbox refusal beside the allowed hook decision (GAP-1789). Without
// a connector explain keeps the pathless answer.
func (set *guardrailProfileSet) explainOnRequestPaths(connectorName string, decide func(profilePath) profileDecision) (decision profileDecision, refusedOn []string, sandboxRefused string) {
	decision = decide(profilePathAny)
	if connectorName == "" {
		return decision, nil, ""
	}
	hook, inspect := decide(profilePathHook), decide(profilePathInspect)
	if hook.Refused != "" {
		refusedOn = append(refusedOn, "hook")
	}
	if inspect.Refused != "" {
		refusedOn = append(refusedOn, "inspect")
	}
	switch len(refusedOn) {
	case 0:
		if decision.Refused != "" {
			return hook, nil, decision.Refused
		}
		return decision, nil, ""
	case 1:
		if decision.Refused == "" {
			if hook.Refused != "" {
				return hook, refusedOn, ""
			}
			return inspect, refusedOn, ""
		}
		return decision, refusedOn, ""
	}
	if decision.Refused == "" {
		return hook, nil, ""
	}
	return decision, nil, ""
}

// explainLiveDecision is what subject's requests on connectorName get from
// the facts the gateway cached for it, decided as explain decides
// (explainOnRequestPaths), and the refusal a sandbox run still gets. A
// 1.0.3 claim of agent (explainAgent) is decided with its binding, as the
// hook decides it (GAP-0019).
func (set *guardrailProfileSet) explainLiveDecision(subject *profileSubject, connectorName, agent string, legacy profileAgentLegacy) (profileDecision, string) {
	live, _, sandboxRefused := set.explainOnRequestPaths(connectorName, func(path profilePath) profileDecision {
		if legacy != nil {
			return set.matchAgent(subject, profileSubjectLookup, connectorName, nil, path, agent, legacy)
		}
		return set.matchResolved(subject, resolveIdentity(subject, nil), profileSubjectLookup, connectorName, nil, path, agent)
	})
	return live, sandboxRefused
}

// sandboxRefusedWarning names the refusal a sandbox run of the account gets
// while its hook and inspect requests are not refused (GAP-1789).
func sandboxRefusedWarning(connectorName, reason string) string {
	return fmt.Sprintf("a sandbox run of this account for %s is refused (%s); its hook and inspect requests are not", connectorName, reason)
}

// profileExplainPrompt says where the managed Windows explain command runs:
// its `& '...'` form is PowerShell's, and an administrator's (cowork-1-0-8
// GAP-0076).
func (set *guardrailProfileSet) profileExplainPrompt() string {
	if runtime.GOOS == "windows" && set.base != nil && set.base.StandaloneEnterprise() {
		return identityRefusalElevatedPrompt
	}
	return ""
}

// profileExplainCommand names the installed administrator command for the
// verified ID. A missing agent ownership fact includes the current verified
// agent ID so explain checks the same assignment as the refused hook.
// Without a verified ID a managed host still gets its own explain command,
// with a placeholder for the account: the per-user `defenseclaw guardrail`
// commands do not run there (GAP-1692).
func (set *guardrailProfileSet) profileExplainCommand(subject *profileSubject, connectorName, agent string, agentNeeded bool) string {
	user := ""
	if subject != nil && profileCommandUser(subject.UserID) {
		user = subject.UserID
	}
	standalone := set.base != nil && set.base.StandaloneEnterprise()
	if user == "" {
		if !standalone {
			return profileExplainList
		}
		user = profileExplainUserPlaceholder
	}
	command := profileExplainOSS + " --user " + user
	if standalone {
		switch runtime.GOOS {
		case "linux":
			command = profileExplainLinux + " --user " + user
		case "darwin":
			command = profileExplainDarwin + " --user " + user
		case "windows":
			// The installed CLI under the registered Program Files, with
			// the user quoted for PowerShell (cowork-1-0-8 GAP-0076).
			command = managed.WindowsAdminCommand("enterprise", "windows", "profile-explain", "--user", user)
		}
	}
	return command + set.profileCommandSuffix(connectorName, agent, agentNeeded)
}

// The explain command of each platform up to its --user argument, and the
// placeholder for an account without a verified ID.
const (
	profileExplainList            = "defenseclaw guardrail profile list"
	profileExplainOSS             = "defenseclaw guardrail profile explain"
	profileExplainUserPlaceholder = "<user>"
)

// The installed administrator commands name the gateway binary through the
// one standalone layout helper, so a layout change moves the producer and
// the display recognizer together.
var (
	profileExplainLinux  = "sudo " + managed.StandaloneGatewayPath("linux") + " enterprise linux profile-explain"
	profileExplainDarwin = "sudo " + managed.StandaloneGatewayPath("darwin") + " enterprise macos profile-explain"
)

// profileCommandSuffix is the --connector and --agent arguments of an
// explain command: a connector the build ships or the configuration names
// (explain without it cannot check the hook and inspect paths of that
// connector) and the verified agent ID, never another value.
func (set *guardrailProfileSet) profileCommandSuffix(connectorName, agent string, agentNeeded bool) string {
	suffix := ""
	if set.profileCommandConnector(connectorName) {
		suffix += " --connector " + profileCommandConnectorArgument(connectorName)
	}
	if agentNeeded && profileCommandAgent(agent) {
		suffix += " --agent " + agent
	}
	return suffix
}

// profileCommandUser reports a verified account ID: a SID or a decimal uid.
func profileCommandUser(id string) bool {
	return id == strings.TrimSpace(id) && useridentity.KindForID(id) != ""
}

// profileCommandConnector reports a connector name the build ships or the
// configuration lists, spelled as a plain token of any length the
// configuration accepts.
func (set *guardrailProfileSet) profileCommandConnector(name string) bool {
	return profileCommandToken(name) && (connector.IsKnownBuiltinConnector(name) || set.knownConnector(name))
}

// profileConnectorPlaceholder stands for the name of a connector the
// administrator configured. The refusal is shown as written, and an
// administrator-chosen value cannot be told from a credential by any check
// of the name alone (and what the display scrub masks depends on the text
// around it), so no configured name rides in the reason: the flag stays so
// the command still checks that connector, and the reason says to substitute
// the name.
const profileConnectorPlaceholder = "<connector>"

// profileCommandConnectorArgument is the value of --connector for a name
// that passed profileCommandConnector: a built-in connector name is ship
// text; any other is the placeholder.
func profileCommandConnectorArgument(name string) string {
	if connector.IsKnownBuiltinConnector(name) {
		return name
	}
	return profileConnectorPlaceholder
}

func profileCommandToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

// profileCommandAgent reports an agent ID as agentidentity derives it:
// the prefix and 16 lower-case hex digits.
func profileCommandAgent(id string) bool {
	digits, ok := strings.CutPrefix(id, agentidentity.AgentIDPrefix)
	if !ok || len(digits) != 16 {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' && r < 'a' || r > 'f' {
			return false
		}
	}
	return true
}

// compactProfiles drops repeated names, keeping the first.
func compactProfiles(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// strictestOf picks the strictest of candidates on the scopes a request
// scans (scans): the first that enforces at least what each of the others
// does there (profileCovers), with covers true; when none does, the
// strictest by hook mode and block_at on the first scope (profileStricter,
// the first of equals), with covers false, which meetOf replaces with the
// candidates' meet.
func (set *guardrailProfileSet) strictestOf(candidates, scans []string) (name string, covers bool) {
	if len(candidates) == 0 {
		return set.defaultProfile, true
	}
	for _, candidate := range candidates {
		if !slices.ContainsFunc(candidates, func(other string) bool { return !set.profileCovers(candidate, other, scans) }) {
			return candidate, true
		}
	}
	first := ""
	if len(scans) > 0 {
		first = scans[0]
	}
	strictest := candidates[0]
	for _, candidate := range candidates[1:] {
		if set.profileStricter(candidate, strictest, first) {
			strictest = candidate
		}
	}
	return strictest, false
}

// provenProfileStore holds the last profile a fully proven decision gave
// each account incarnation (identityIncarnation.key), for the unproven
// rule: an outage never selects a weaker profile than the one the same
// account was last proven to have. Priority mode keeps a separate entry for
// each request scope. It keeps one incarnation per uid or SID:
// once another account is proven to hold it (another token, or one with no
// token), the former one's profile is forgotten, so it never reaches the
// new account, nor the former one's block message. It is per profile set,
// so a configuration change starts it empty, and bounded.
type provenProfileStore struct {
	mu    sync.Mutex
	byKey map[string]provenProfile
	// holders maps a uid or SID (provenProfileHolder) to the key of the
	// incarnation whose profile is kept for it.
	holders map[string]string
	counts  map[string]int
	order   []string
}

type provenProfile struct {
	profile, holder, incarnation string
}

// provenProfileStoreMax bounds a provenProfileStore.
const provenProfileStoreMax = 4096

func provenProfileHolder(inc identityIncarnation) string {
	return inc.Kind + "\x00" + strings.ToLower(inc.ID)
}

func provenProfileKey(incarnation, scope string) string {
	if scope == "" {
		return incarnation
	}
	return incarnation + "\x00" + scope
}

// note keeps profile for inc, an incarnation a fully proven decision
// resolved.
func (s *provenProfileStore) note(inc identityIncarnation, profile string) {
	s.noteScoped(inc, "", profile)
}

// noteScoped keeps the last proven priority decision for one request scope.
// Strictest decisions use the empty scope and retain their existing behavior.
func (s *provenProfileStore) noteScoped(inc identityIncarnation, scope, profile string) {
	if s == nil || inc.ID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	incarnation := inc.key()
	s.forgetOtherHolderLocked(inc, incarnation)
	if incarnation == "" {
		return
	}
	key := provenProfileKey(incarnation, scope)
	if s.byKey == nil {
		s.byKey, s.holders, s.counts = map[string]provenProfile{}, map[string]string{}, map[string]int{}
	}
	if _, ok := s.byKey[key]; !ok {
		if len(s.order) >= provenProfileStoreMax {
			s.forgetLocked(s.order[0])
		}
		s.order = append(s.order, key)
		s.counts[incarnation]++
	}
	holder := provenProfileHolder(inc)
	s.byKey[key] = provenProfile{profile: profile, holder: holder, incarnation: incarnation}
	s.holders[holder] = incarnation
}

// get returns the profile kept for inc. accountProven reports that this
// pass proved which account holds inc's ID: when that is another
// incarnation than the one kept, the kept one is forgotten.
func (s *provenProfileStore) get(inc identityIncarnation, accountProven bool) (string, bool) {
	return s.getScoped(inc, "", accountProven)
}

func (s *provenProfileStore) getScoped(inc identityIncarnation, scope string, accountProven bool) (string, bool) {
	if s == nil || inc.ID == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	incarnation := inc.key()
	if accountProven {
		s.forgetOtherHolderLocked(inc, incarnation)
	}
	if incarnation == "" {
		return "", false
	}
	key := provenProfileKey(incarnation, scope)
	kept, ok := s.byKey[key]
	return kept.profile, ok
}

// forgetOtherHolderLocked forgets the profile kept for inc's ID when it was
// kept for another incarnation than key (a recreated account, or one that
// no token names). s.mu is held.
func (s *provenProfileStore) forgetOtherHolderLocked(inc identityIncarnation, incarnation string) {
	holder := provenProfileHolder(inc)
	if previous, ok := s.holders[holder]; ok && previous != incarnation {
		for key, kept := range s.byKey {
			if kept.holder == holder && kept.incarnation == previous {
				s.forgetLocked(key)
			}
		}
	}
}

// forgetLocked drops the profile kept under key. s.mu is held.
func (s *provenProfileStore) forgetLocked(key string) {
	kept, ok := s.byKey[key]
	if !ok {
		return
	}
	delete(s.byKey, key)
	s.counts[kept.incarnation]--
	if s.counts[kept.incarnation] == 0 {
		delete(s.counts, kept.incarnation)
		if s.holders[kept.holder] == kept.incarnation {
			delete(s.holders, kept.holder)
		}
	}
	s.order = slices.DeleteFunc(s.order, func(k string) bool { return k == key })
}

// profileCoverConnectors are the scopes a decision on connectorName may
// scan when no inspect route recorded its scope (requestScanScopes). A
// connector's request scans that connector's rules and settings, which
// already inherit the global ones, so the global scope is not compared:
// a profile that blocks only globally does not apply to it. An unscoped
// decision may scan the global scope or the gateway connector's.
func (set *guardrailProfileSet) profileCoverConnectors(connectorName string) []string {
	if connectorName = canonicalConnectorRulePackKey(connectorName); connectorName != "" {
		return []string{connectorName}
	}
	if gateway := canonicalConnectorRulePackKey(connectorNameForConfig(set.base)); gateway != "" {
		return []string{"", gateway}
	}
	return []string{""}
}

// scanScopes is scans, or profileCoverConnectors(connectorName) when the
// caller recorded none.
func (set *guardrailProfileSet) scanScopes(connectorName string, scans []string) []string {
	if scans != nil {
		return scans
	}
	return set.profileCoverConnectors(connectorName)
}

// profileCovers compares candidates when choosing a profile, on both paths:
// the profile chosen is named the same for a request on any path. Equal
// sandbox sections keep an unproven fallback under a combined name instead
// of disclosing one candidate's profile as if its assignment were proven.
func (set *guardrailProfileSet) profileCovers(a, b string, connectors []string) bool {
	return set.profileCoverage(a, b, connectors, profilePathAny, false)
}

// provenProfileCovers asks whether an already proven selection covers an
// uncertain assignment for a request on path. Its effective sandbox floor
// may be stricter than the uncertain profile's floor, including when it is a
// combination of profiles.
func (set *guardrailProfileSet) provenProfileCovers(a, b string, connectors []string, path profilePath) bool {
	if members, ok := config.ProfileMeetMembers(a); ok && slices.Contains(members, b) && set.meet(a) != nil {
		return true
	}
	return set.profileCoverage(a, b, connectors, path, true)
}

// profileCoverage checks the sandbox floor for a pathless decision and the
// host-run requirement on a standalone enterprise concrete path.
// On path (on both the hook and inspect path for profilePathAny) where b blocks, a
// blocks there too with what it decides that path with (profilePathConfig),
// scanning every rule pack b scans there (scansRulePacksOf, and for
// profilePathAny every pack b scans on either), from a block level at or
// below b's and a HILT that asks wherever b's asks. Where b only observes,
// its guardrail settings do not matter: an uncertain profile that only
// observes a request's path cannot change that request's decision. A name
// that is not a profile is the base configuration. alert_at and
// block_message do not enforce anything and are not compared.
func (set *guardrailProfileSet) profileCoverage(a, b string, connectors []string, path profilePath, effectiveSandbox bool) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return true
	}
	ca, cb := set.profileConfig(a), set.profileConfig(b)
	if ca == nil || cb == nil {
		return false
	}
	if effectiveSandbox && (path == profilePathAny ||
		set.base.StandaloneEnterprise() && (set.profileRequiresSandbox(a) || set.profileRequiresSandbox(b))) {
		// A standalone host hook reads required_for from the selected
		// profile's floor after this choice. Even on a concrete path, an
		// uncertain floor that requires a sandbox cannot be dropped.
		if !set.sandboxFloorCovers(a, b) {
			return false
		}
	} else if !effectiveSandbox && !reflect.DeepEqual(set.profileSandbox(a), set.profileSandbox(b)) {
		return false
	}
	paths := []profilePath{path}
	if path == profilePathAny {
		paths = []profilePath{profilePathHook, profilePathInspect}
	}
	for _, name := range connectors {
		for _, on := range paths {
			if !set.pathCovers(a, b, name, on, path) {
				return false
			}
		}
	}
	return true
}

func (set *guardrailProfileSet) profileRequiresSandbox(name string) bool {
	if name == "" {
		return len(set.base.Sandbox.Admin.RequiredFor) > 0
	}
	derived, ok := set.derivedProfile(name)
	return ok && len(derived.Sandbox.RequiredFor) > 0
}

// pathCovers is profileCoverage on one connector and path, for a request on
// request (path, or profilePathAny).
func (set *guardrailProfileSet) pathCovers(a, b, name string, path, request profilePath) bool {
	ca, cb := set.profilePathConfig(a, path), set.profilePathConfig(b, path)
	if !configBlocksOn(cb, name, path) {
		return true
	}
	if !configBlocksOn(ca, name, path) {
		return false
	}
	if !set.scansRulePacksOf(a, b, name, path) || request != path && !set.scansRulePacksOf(a, b, name, request) {
		return false
	}
	blockA, _ := guardrailThresholdRanks(resolveThresholds(ca, name))
	blockB, _ := guardrailThresholdRanks(resolveThresholds(cb, name))
	proxyA, _ := guardrailThresholdRanks(resolveGuardrailThresholds(&ca.Guardrail, name))
	proxyB, _ := guardrailThresholdRanks(resolveGuardrailThresholds(&cb.Guardrail, name))
	if blockA > blockB || proxyA > proxyB {
		return false
	}
	return hiltCovers(hiltEnabledForConfig(ca, name), hiltMinRankForConfig(ca, name), hiltEnabledForConfig(cb, name), hiltMinRankForConfig(cb, name)) &&
		hiltCovers(hiltEnabled(&ca.Guardrail, name), hiltMinRank(&ca.Guardrail, name), hiltEnabled(&cb.Guardrail, name), hiltMinRank(&cb.Guardrail, name))
}

// profilePathConfig is the configuration profile name decides a request on
// path with: a meet's for that path (profileMeet.pathConfig), else
// profileConfig's.
func (set *guardrailProfileSet) profilePathConfig(name string, path profilePath) *config.Config {
	if meet := set.meet(strings.TrimSpace(name)); meet != nil {
		return meet.pathConfig(path)
	}
	return set.profileConfig(name)
}

// rulePackID is the composed rule pack a profile scans one connector with:
// its scope key (directory and rules) and its named reference.
type rulePackID struct {
	key string
	ref config.RulePackRef
}

// scannedRulePacks are the pack IDs relevant to enforcement coverage on a
// connector and path. An explicit meet also scans observing members for
// audit; this coverage proof only needs the members that can enforce there.
// ok is false for a meet this set cannot derive.
func (set *guardrailProfileSet) scannedRulePacks(name, connectorName string, path profilePath) (packs []rulePackID, ok bool) {
	members := []string{strings.TrimSpace(name)}
	if config.IsProfileMeet(members[0]) {
		meet := set.meet(members[0])
		if meet == nil {
			return nil, false
		}
		members = set.enforcingMembers(meet.members, connectorName, path)
	}
	for _, member := range members {
		cfg := set.profileConfig(member)
		if cfg == nil {
			return nil, false
		}
		id := rulePackID{key: effectiveRulePackKey(cfg, connectorName), ref: cfg.Guardrail.EffectiveRulePackRef(connectorName)}
		if !slices.ContainsFunc(packs, func(have rulePackID) bool { return reflect.DeepEqual(have, id) }) {
			packs = append(packs, id)
		}
	}
	return packs, len(packs) > 0
}

// scansRulePacksOf reports whether a scans connectorName on path with
// everything b scans there: every rule pack of b's is one of a's (so every rule b
// enforces is in a's rules, every sensitive tool b inspects is inspected,
// and a allows only what b allows). The same first pack is required as a
// conservative check on judge prompts and local patterns. Anything else is not proved: an uncertain
// assignment it decides keeps its missing fact.
func (set *guardrailProfileSet) scansRulePacksOf(a, b, connectorName string, path profilePath) bool {
	packsA, okA := set.scannedRulePacks(a, connectorName, path)
	packsB, okB := set.scannedRulePacks(b, connectorName, path)
	if !okA || !okB || !reflect.DeepEqual(packsA[0], packsB[0]) {
		return false
	}
	for _, pack := range packsB {
		if !slices.ContainsFunc(packsA, func(have rulePackID) bool { return reflect.DeepEqual(have, pack) }) {
			return false
		}
	}
	return true
}

// hiltCovers reports whether a HILT (enabledA, from severity rank minA)
// asks wherever another one asks. A confirm stands only below the block
// level, so asking more never allows more.
func hiltCovers(enabledA bool, minA int, enabledB bool, minB int) bool {
	return !enabledB || (enabledA && minA <= minB)
}

// sandboxFloorCovers compares the effective floors, including all members of
// a combined profile. Reapplying b's floor to a must change nothing; a pack
// conflict or any incomparable setting keeps the assignment uncertain.
func (set *guardrailProfileSet) sandboxFloorCovers(a, b string) bool {
	floor := func(name string) (config.SandboxAdminConfig, bool) {
		if name == "" {
			base, err := config.TightenOpenShellAdmin(set.base.Sandbox.Admin, nil)
			return base, err == nil
		}
		derived, ok := set.derivedProfile(name)
		return derived.Sandbox, ok
	}
	fa, ok := floor(a)
	if !ok {
		return false
	}
	fb, ok := floor(b)
	if !ok {
		return false
	}
	tightened, err := config.TightenOpenShellAdmin(fa, &fb)
	return err == nil && reflect.DeepEqual(tightened, fa)
}

// profileSandbox is the raw sandbox section of a named profile. A combined
// profile has no raw section; its effective floor is checked separately.
func (set *guardrailProfileSet) profileSandbox(name string) *config.SandboxAdminConfig {
	if set.base == nil {
		return nil
	}
	return set.base.Guardrail.Profiles[name].Sandbox
}

// profileStricter orders profiles that do not cover each other: a blocks
// (action) where b only observes, or both block and a blocks from a lower
// severity (block_at). A block_at left unset is the level the rule pack of
// the connector blocks from, so a profile that sets one is compared with that
// level (GAP-0732). A name that is not a profile is the base configuration.
func (set *guardrailProfileSet) profileStricter(a, b, connectorName string) bool {
	ca, cb := set.profileConfig(a), set.profileConfig(b)
	modeA, modeB := ca.HookModeForConnector(connectorName), cb.HookModeForConnector(connectorName)
	if modeA != modeB {
		return modeA == "action"
	}
	rankA, rankB := blockAtRank(ca, connectorName), blockAtRank(cb, connectorName)
	if rankA > 0 && rankB > 0 {
		return rankA > rankB
	}
	// guardrailThresholdRanks counts up from LOW, so a lower level blocks more.
	effA, _ := guardrailThresholdRanks(resolveThresholds(ca, connectorName))
	effB, _ := guardrailThresholdRanks(resolveThresholds(cb, connectorName))
	return effA < effB
}

// profileConfig is the configuration a decision for profile name applies.
func (set *guardrailProfileSet) profileConfig(name string) *config.Config {
	if derived, ok := set.derivedProfile(name); ok && derived.Config != nil {
		return derived.Config
	}
	return set.base
}

// blockAtRank ranks cfg's block_at for connectorName: 4 for LOW (blocks
// most) to 1 for CRITICAL, 0 when unset (the rule pack decides).
func blockAtRank(cfg *config.Config, connectorName string) int {
	if cfg == nil {
		return 0
	}
	switch cfg.Guardrail.EffectiveBlockAt(connectorName) {
	case "LOW":
		return 4
	case "MEDIUM":
		return 3
	case "HIGH":
		return 2
	case "CRITICAL":
		return 1
	}
	return 0
}
