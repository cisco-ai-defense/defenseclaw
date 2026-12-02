// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRuntimeRunnerRunsNothingWithoutTheBinary(t *testing.T) {
	if _, err := os.Lstat(RuntimeBinary); err == nil {
		t.Skip("this host has a Shirudo runtime binary")
	}
	called := false
	run := RuntimeRunner(func(string) bool { called = true; return true })
	if _, err := run(context.Background(), "status", "--json"); err == nil || !strings.Contains(err.Error(), "not on this host") {
		t.Fatalf("err %v", err)
	}
	if called {
		t.Fatal("the trust check ran for a binary that is not there")
	}
}

func TestCappedOutput(t *testing.T) {
	c := &capped{limit: 4}
	_, _ = c.Write([]byte("abc"))
	_, _ = c.Write([]byte("def"))
	if !c.over || c.String() != "abcd" {
		t.Fatalf("%q over=%v", c.String(), c.over)
	}
}

func TestStatusCache(t *testing.T) {
	calls := 0
	ok := fixture(t, "status-ok.json")
	now := time.Unix(100, 0)
	cache := &StatusCache{
		Run: func(context.Context, ...string) ([]byte, error) { calls++; return ok, nil },
		TTL: 30 * time.Second, Now: func() time.Time { return now },
	}
	for i := 0; i < 3; i++ {
		if s, err := cache.Get(context.Background()); err != nil || s.Verdict != VerdictOK {
			t.Fatal(s, err)
		}
	}
	now = now.Add(31 * time.Second)
	_, _ = cache.Get(context.Background())
	if calls != 2 {
		t.Fatalf("calls = %d", calls)
	}
}
