// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"math"
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Priority selection (guardrail.profile_selection: priority).
//
// Every assignment is scored yes, no or maybe exactly as under strictest
// (assignmentState). The decision is the "yes" profile with the lowest
// guardrail.profiles.<p>.priority, else guardrail.default_profile, which
// ranks below every other profile. The strictest-meet rule (meetOf) is not
// used. A "maybe" ranked above the best "yes", or any ranked "maybe" when
// there is no "yes", is uncertainty: the account's last fully proven profile
// (provenProfileStore) applies, and without one the request is refused with
// the facts that are missing (identityUncertaintyReason). Uncertainty never
// lands silently on the default. A proven profile is scoped to the connector
// and agent that established it, because assignments can select either.

// profileHit is one assignment that selects the subject.
type profileHit struct {
	index         int
	profile       string
	reason, group string
}

// profileRankDefault is the rank of guardrail.default_profile and of any
// profile without a priority: below every ranked profile.
const profileRankDefault = math.MaxInt

func priorityProofScope(subject *profileSubject, connectorName, agent string) string {
	workload := ""
	if subject != nil {
		workload = subject.substrateWorkload
	}
	return connectorName + "\x00" + agent + "\x00" + workload
}

// profileRanks is each profile's priority, or nil under strictest.
func profileRanks(cfg *config.Config) map[string]int {
	if cfg == nil || !cfg.Guardrail.PrioritySelection() {
		return nil
	}
	ranks := make(map[string]int, len(cfg.Guardrail.Profiles))
	for name, profile := range cfg.Guardrail.Profiles {
		if profile.Priority > 0 {
			ranks[name] = profile.Priority
		}
	}
	return ranks
}

// profileRank is name's rank under priority selection (lower wins).
func (set *guardrailProfileSet) profileRank(name string) int {
	if rank, ok := set.ranks[name]; ok {
		return rank
	}
	return profileRankDefault
}

// bestRanked is the hit whose profile ranks highest (the first assignment of
// equals: only unranked profiles tie, and the loader refuses a priority on
// any profile but the default one).
func (set *guardrailProfileSet) bestRanked(yes []profileHit) (profileHit, bool) {
	if len(yes) == 0 {
		return profileHit{}, false
	}
	best := yes[0]
	for _, h := range yes[1:] {
		if set.profileRank(h.profile) < set.profileRank(best.profile) {
			best = h
		}
	}
	return best, true
}

// rankedAbove are the maybe profiles that rank above rank, in assignment
// order, with the facts each depends on.
func (set *guardrailProfileSet) rankedAbove(rank int, maybe []string, maybeNeeds [][]string) (names, needed []string) {
	for i, name := range maybe {
		if set.profileRank(name) >= rank {
			continue
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
		for _, fact := range maybeNeeds[i] {
			if !slices.Contains(needed, fact) {
				needed = append(needed, fact)
			}
		}
	}
	return names, needed
}

// selectByPriority is selectProfile under guardrail.profile_selection:
// priority (see the top of this file).
func (set *guardrailProfileSet) selectByPriority(subject *profileSubject, res identityResolution, source, connectorName string,
	scans []string, path profilePath, agent string, verified bool, yes []profileHit, maybe []string, maybeNeeds [][]string) profileDecision {
	best, matched := set.bestRanked(yes)
	proven, bestRank := set.defaultProfile, profileRankDefault
	if matched {
		proven, bestRank = best.profile, set.profileRank(best.profile)
	}
	var candidates []string
	for _, h := range yes {
		candidates = append(candidates, h.profile)
	}
	candidates = compactProfiles(candidates)
	provenDecision := func() profileDecision {
		if !matched {
			reason := profileMatchDefault
			switch {
			case !verified:
				reason = profileMatchDefaultUnverified
			case subject.LookupFailed || subject.GroupsUnknown:
				reason = profileMatchDefaultLookupFailed
			}
			return set.decision(set.defaultProfile, reason, "", source)
		}
		decision := set.decision(best.profile, best.reason, best.group, source)
		decision.Assignment = best.index
		if len(candidates) > 1 {
			decision.Candidates = candidates
		}
		return decision
	}
	uncertain, needed := set.rankedAbove(bestRank, maybe, maybeNeeds)
	if set.holderFallbackApplies(subject, verified, needed, scans, path, proven, uncertain) {
		decision := set.decision(proven, profileMatchDefaultLookupFailed, "", source)
		if matched {
			decision = provenDecision()
		}
		decision.Unproven = []string{"account:unknown"}
		decision.holderFallback = true
		return withPrioritySelection(decision)
	}
	if !verified || len(needed) == 0 {
		decision := provenDecision()
		if verified && res.proven() {
			set.provenProfiles.noteScoped(res.Incarnation, priorityProofScope(subject, connectorName, agent), decision.Name)
		}
		return withPrioritySelection(decision)
	}
	// A profile that ranks above the best proven one may apply. The last
	// profile proven for this account incarnation applies; without one the
	// request is refused, naming the facts that are missing.
	all := append([]string{set.defaultProfile}, candidates...)
	all = compactProfiles(append(all, uncertain...))
	if last, ok := set.provenProfiles.getScoped(res.Incarnation, priorityProofScope(subject, connectorName, agent), res.Account == proofProven); ok {
		// A previously proven profile can be kept only if it is the best
		// profile proven on this request or a higher-ranked assignment whose
		// facts are now missing. This also keeps a previously proven default
		// when no assignment is currently proven, in the same request scope.
		if last == proven || slices.Contains(uncertain, last) {
			decision := set.decision(last, profileMatchDefaultLookupFailed, "", source)
			decision.Unproven = orderedFacts(needed)
			decision.Candidates = compactProfiles(append(all, last))
			return withPrioritySelection(decision)
		}
	}
	decision := set.decision(proven, profileMatchDefaultLookupFailed, "", source)
	if matched {
		decision = provenDecision()
		decision.Match = profileMatchDefaultLookupFailed
	}
	decision.Unproven = orderedFacts(needed)
	decision.Candidates = all
	decision.Refused = set.identityUncertaintyReason(subject, decision.Unproven, connectorName, agent)
	return withPrioritySelection(decision)
}

// withPrioritySelection marks a decision made under priority selection, so
// explain and the decision records name the rule (strictest decisions carry
// nothing new and stay unchanged).
func withPrioritySelection(decision profileDecision) profileDecision {
	decision.Selection = config.ProfileSelectionPriority
	return decision
}
