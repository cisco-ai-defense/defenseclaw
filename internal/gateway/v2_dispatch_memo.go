// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

var v2DispatchMemoOff atomic.Bool

type v2DispatchMemoKey struct{}

type v2DispatchMemo struct {
	mu      sync.Mutex
	entries map[string][]*v2DispatchMemoEntry
}

type v2DispatchMemoRefs struct {
	ctx        context.Context
	budget     *trustedActionBudget
	generation *compiledRulePackCategories
	targetMemo *hookpaths.TargetMemo
	tiers      *decide.Table
}

type v2DispatchMemoEntry struct {
	key      trustedActionRequest
	refs     v2DispatchMemoRefs
	cost     uint64
	findings []RuleFinding
}

func v2DispatchWithMemo(
	parent context.Context,
	request trustedActionRequest,
	run func(context.Context, trustedActionRequest) []RuleFinding,
) []RuleFinding {
	if v2DispatchMemoOff.Load() {
		return run(parent, request)
	}
	if parent == nil {
		parent = context.Background()
	}
	memo, _ := parent.Value(v2DispatchMemoKey{}).(*v2DispatchMemo)
	if memo == nil {
		memo = &v2DispatchMemo{entries: make(map[string][]*v2DispatchMemoEntry)}
		return run(context.WithValue(parent, v2DispatchMemoKey{}, memo), request)
	}
	if request.record != nil || request.recordTelemetry != nil || request.recordEffectShadow != nil ||
		request.aliasPending != nil || request.guestWriteClaimOnly != nil || request.guestByNameOnly != nil ||
		request.overBudgetOmission != nil || request.unresolvedTarget != nil || request.resolvedTarget != nil ||
		request.nonWriteMention != nil || request.unknownMention != nil ||
		request.conflictSource != nil || request.guestClaimHomePlaces != nil || request.guestHomePlaces != nil ||
		request.preservedHookConfigTargets != nil ||
		trustedActionFaultHook != nil ||
		parent.Err() != nil {
		return run(parent, request)
	}
	key, refs := v2DispatchMemoKeyOf(parent, request)
	bucket := request.Input.Tool + "\x00" + request.Input.Command + "\x00" + request.LegacyText
	beforeCost := uint64(0)
	if request.budget != nil {
		beforeCost = request.budget.consumed
		if request.budget.reached {
			return run(parent, request)
		}
	}
	memo.mu.Lock()
	for _, e := range memo.entries[bucket] {
		if e.refs == refs && reflect.DeepEqual(e.key, key) {
			if request.budget != nil && beforeCost+e.cost >= trustedActionDispatchMaxCost {
				continue
			}
			if request.budget != nil {
				request.budget.consumed += e.cost
			}
			got := cloneRuleFindings(e.findings)
			memo.mu.Unlock()
			return got
		}
	}
	memo.mu.Unlock()

	findings := run(parent, request)
	if parent.Err() != nil {
		return findings
	}
	cost := uint64(0)
	if request.budget != nil {
		if request.budget.reached || request.budget.consumed < beforeCost {
			return findings
		}
		cost = request.budget.consumed - beforeCost
	}
	memo.mu.Lock()
	if len(memo.entries[bucket]) < 16 {
		memo.entries[bucket] = append(memo.entries[bucket], &v2DispatchMemoEntry{
			key:      key,
			refs:     refs,
			cost:     cost,
			findings: cloneRuleFindings(findings),
		})
	}
	memo.mu.Unlock()
	return findings
}

func v2DispatchMemoKeyOf(ctx context.Context, request trustedActionRequest) (trustedActionRequest, v2DispatchMemoRefs) {
	refs := v2DispatchMemoRefs{
		ctx:        ctx,
		budget:     request.budget,
		generation: request.generation,
		targetMemo: request.targetMemo,
		tiers:      request.Tiers,
	}
	key := request
	key.budget = nil
	key.generation = nil
	key.targetMemo = nil
	key.Tiers = nil
	key.Input.CredentialWalkBudget = nil
	key.hookCall = hookpaths.Call{}
	key.wrapperMemo = nil
	key.windowsPowerShellReading = nil
	return key, refs
}

const v2BuiltInEvalBudgetUnits = 64

func v2ChargeBuiltInBudget(budget *trustedActionBudget, startCost uint64) {
	if budget == nil || budget.reached || budget.consumed > startCost {
		return
	}
	for range v2BuiltInEvalBudgetUnits {
		if budget.spent() {
			return
		}
		budget.consumed++
	}
}
