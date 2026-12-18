// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cloudreg

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type invalidationAwareProvider struct {
	fakeProvider
	calls   atomic.Int32
	budget  time.Duration
	ctxDone <-chan struct{}
}

func (p *invalidationAwareProvider) TokenAfterInvalidation(ctx context.Context, budget time.Duration) (string, error) {
	p.calls.Add(1)
	p.budget = budget
	p.ctxDone = ctx.Done()
	return p.Token(ctx)
}

func TestLastTokenAtTracksCachedAndFetchedTokens(t *testing.T) {
	inner := &fakeProvider{token: "t"}
	if !LastTokenAt(inner).IsZero() {
		t.Fatal("an unwrapped provider reported a token time")
	}
	cached := WithTokenCache(inner, time.Minute)
	if !LastTokenAt(cached).IsZero() {
		t.Fatal("a provider that gave no token reported a token time")
	}
	before := time.Now()
	if _, err := cached.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	fetched := LastTokenAt(cached)
	if fetched.Before(before) {
		t.Fatalf("fetch time %s before %s", fetched, before)
	}
	if _, err := cached.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if LastTokenAt(cached).Before(fetched) {
		t.Fatal("a cache hit did not advance the token time")
	}
	inner.token = ""
	cached.Invalidate()
	at := LastTokenAt(cached)
	if _, err := cached.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !LastTokenAt(cached).Equal(at) {
		t.Fatal("an empty token advanced the token time")
	}
}

func TestTokenCacheForwardsInvalidationRecoveryBudget(t *testing.T) {
	inner := &invalidationAwareProvider{fakeProvider: fakeProvider{token: "fresh"}}
	cached := WithTokenCache(inner, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider, ok := cached.(InvalidationTokenProvider)
	if !ok {
		t.Fatal("token cache hid invalidation-aware provider capability")
	}
	token, err := provider.TokenAfterInvalidation(ctx, 250*time.Millisecond)
	if err != nil || token != "fresh" {
		t.Fatalf("TokenAfterInvalidation = %q, %v", token, err)
	}
	if inner.calls.Load() != 1 || inner.budget != 250*time.Millisecond || inner.ctxDone != ctx.Done() {
		t.Fatalf("forwarded calls/budget/context = %d/%s/%t", inner.calls.Load(), inner.budget, inner.ctxDone == ctx.Done())
	}
}
