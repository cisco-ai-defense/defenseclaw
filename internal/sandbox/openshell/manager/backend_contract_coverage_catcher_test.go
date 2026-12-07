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
	mu   sync.Mutex
	hits map[string]int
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

type contractCoverageBackend struct {
	backend.Backend
	calls *contractCoverageCalls
}

func (b *contractCoverageBackend) Unblock(ctx context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error) {
	if req.Sandbox == "no-such-sandbox" {
		b.calls.hit("Unblock")
	}
	return b.Backend.Unblock(ctx, req)
}

func (b *contractCoverageBackend) PolicyTest(ctx context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error) {
	if req.Sandbox == "no-such-sandbox" {
		b.calls.hit("PolicyTest")
	}
	return b.Backend.PolicyTest(ctx, req)
}

func (b *contractCoverageBackend) Explain(ctx context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error) {
	if req.Sandbox == "no-such-sandbox" {
		b.calls.hit("Explain")
	}
	return b.Backend.Explain(ctx, req)
}

func (b *contractCoverageBackend) Approvals(ctx context.Context, sandbox string) ([]sandboxapi.Approval, error) {
	if sandbox == "no-such-sandbox" {
		b.calls.hit("Approvals")
	}
	return b.Backend.Approvals(ctx, sandbox)
}

func (b *contractCoverageBackend) PolicyDecision(ctx context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error) {
	if req.Sandbox == "no-such-sandbox" {
		b.calls.hit("PolicyDecision")
	}
	return b.Backend.PolicyDecision(ctx, req)
}

func (b *contractCoverageBackend) DecideApproval(ctx context.Context, id string, decision sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error) {
	result, err := b.Backend.DecideApproval(ctx, id, decision)
	if err == nil {
		b.calls.hit("DecideIssuedApproval")
	}
	return result, err
}

// TestBackendContractExercisesRouterCallsAndIssuedApproval is a coverage
// guard for the shared backend contract. The contract's own assertions still
// check the responses; this test proves its rows actually call those verbs.
func TestBackendContractExercisesRouterCallsAndIssuedApproval(t *testing.T) {
	calls := &contractCoverageCalls{hits: map[string]int{}}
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
	for _, name := range []string{"Unblock", "PolicyTest", "Explain", "Approvals", "PolicyDecision", "DecideIssuedApproval"} {
		if got := calls.count(name); got == 0 {
			t.Errorf("backend contract never exercised %s", name)
		}
	}
}
