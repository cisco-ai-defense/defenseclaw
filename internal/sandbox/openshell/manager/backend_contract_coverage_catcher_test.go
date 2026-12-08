// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package manager

import (
	"context"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backendtest"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

type contractCoverageCalls struct {
	mu     sync.Mutex
	hits   map[string]int
	issued map[string]struct{}
}

func (c *contractCoverageCalls) hit(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits[name]++
}

func (c *contractCoverageCalls) count(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits[name]
}

func (c *contractCoverageCalls) rememberIssued(approvals []sandboxapi.Approval) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, approval := range approvals {
		c.issued[approval.ID] = struct{}{}
	}
}

func (c *contractCoverageCalls) decidedIssued(id, decision string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.issued[id]; ok {
		c.hits["DecideIssuedApproval/"+decision]++
	}
}

func contractCoverageRoute(sandbox string) string {
	if sandbox == "no-such-sandbox" {
		return "unknown"
	}
	if sandbox == "" {
		return "all"
	}
	return "real"
}

type contractCoverageBackend struct {
	backend.Backend
	calls *contractCoverageCalls
}

func (b *contractCoverageBackend) Unblock(ctx context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error) {
	b.calls.hit("Unblock/" + contractCoverageRoute(req.Sandbox))
	return b.Backend.Unblock(ctx, req)
}

func (b *contractCoverageBackend) PolicyTest(ctx context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error) {
	b.calls.hit("PolicyTest/" + contractCoverageRoute(req.Sandbox))
	return b.Backend.PolicyTest(ctx, req)
}

func (b *contractCoverageBackend) Explain(ctx context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error) {
	b.calls.hit("Explain/" + contractCoverageRoute(req.Sandbox))
	return b.Backend.Explain(ctx, req)
}

func (b *contractCoverageBackend) Approvals(ctx context.Context, sandbox string) ([]sandboxapi.Approval, error) {
	b.calls.hit("Approvals/" + contractCoverageRoute(sandbox))
	approvals, err := b.Backend.Approvals(ctx, sandbox)
	if err == nil {
		b.calls.rememberIssued(approvals)
	}
	return approvals, err
}

func (b *contractCoverageBackend) PolicyDecision(ctx context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error) {
	b.calls.hit("PolicyDecision/" + contractCoverageRoute(req.Sandbox))
	return b.Backend.PolicyDecision(ctx, req)
}

func (b *contractCoverageBackend) DecideApproval(ctx context.Context, id string, decision sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error) {
	result, err := b.Backend.DecideApproval(ctx, id, decision)
	if err == nil {
		b.calls.decidedIssued(id, decision.Decision)
	}
	return result, err
}

// TestBackendContractExercisesRouterCallsAndIssuedApproval guards the shared
// contract's unknown-name routes and approval decision, then checks held-name
// routing directly with a real OpenShell sandbox (managed for PolicyDecision).
func TestBackendContractExercisesRouterCallsAndIssuedApproval(t *testing.T) {
	calls := &contractCoverageCalls{hits: map[string]int{}, issued: map[string]struct{}{}}
	backendtest.Run(t, func(t *testing.T) backendtest.Env {
		e := newEnv(t, nil)
		e.run()
		return backendtest.Env{
			Backend: &contractCoverageBackend{Backend: e.m, calls: calls},
			Request: func(name string) sandboxapi.CreateRequest {
				return sandboxapi.CreateRequest{Name: name, Harness: "claudecode", Project: e.otherProject(name)}
			},
			Ask: func(t *testing.T, name string) {
				e.watch.waitStarted(t, name)
				e.addChunk(name, chunk("allow_pg", "host.openshell.internal", 5432))
				e.draft(name)
			},
		}
	})
	t.Run("ManagedUnknownName", func(t *testing.T) {
		backendtest.RunManaged(t, func(t *testing.T) backendtest.Env {
			e, _ := managedEnv(t, nil)
			e.run()
			return backendtest.Env{Backend: &contractCoverageBackend{Backend: e.m, calls: calls}}
		})
	})
	t.Run("RealName", func(t *testing.T) {
		e := newEnv(t, nil)
		e.run()
		b := &contractCoverageBackend{Backend: e.m, calls: calls}
		const name = "contract-routed"
		if _, err := b.Create(t.Context(), sandboxapi.CreateRequest{Name: name, Harness: "claudecode", Project: e.otherProject(name)}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Unblock(t.Context(), sandboxapi.UnblockRequest{Sandbox: name, Host: "example.org"}); err != nil {
			t.Fatalf("real Unblock: %v", err)
		}
		if result, err := b.PolicyTest(t.Context(), sandboxapi.PolicyTestRequest{Sandbox: name, Checks: []sandboxapi.PolicyCheck{{Host: "example.org", Port: 443}}}); err != nil || result == nil || result.Sandbox != name {
			t.Fatalf("real PolicyTest: %v", err)
		}
		if result, err := b.Explain(t.Context(), sandboxapi.ExplainRequest{Sandbox: name}); err != nil || result == nil {
			t.Fatalf("real Explain: %v", err)
		}
		if _, err := b.Approvals(t.Context(), name); err != nil {
			t.Fatalf("real Approvals: %v", err)
		}
	})
	t.Run("ManagedRealPolicyDecision", func(t *testing.T) {
		e, _ := managedEnv(t, nil)
		e.live(sandboxapi.CreateRequest{Name: "contract-policy"})
		e.register("contract-policy")
		b := &contractCoverageBackend{Backend: e.m, calls: calls}
		result, err := b.PolicyDecision(t.Context(), sandboxapi.PolicyDecisionRequest{Sandbox: "contract-policy", Host: "example.org", Kind: "block"})
		if err != nil || result == nil || result.Sandbox != "contract-policy" || result.Kind != "block" {
			t.Fatalf("managed real PolicyDecision = %+v, %v", result, err)
		}
	})
	for _, name := range []string{"Unblock", "PolicyTest", "Explain", "Approvals", "PolicyDecision"} {
		if got := calls.count(name + "/unknown"); got == 0 {
			t.Errorf("backend contract never exercised %s on unknown sandbox", name)
		}
	}
	if calls.count("DecideIssuedApproval/approve") == 0 {
		t.Error("backend contract never approved an ID returned by Approvals")
	}
}
