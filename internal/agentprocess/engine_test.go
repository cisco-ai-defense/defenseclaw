// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package agentprocess

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// The wall-clock start of a process is never after now and, for this test
// process, not long before it; an unknown start is zero.
func TestEngineWallStartOfThisProcess(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("no process table on " + runtime.GOOS)
	}
	lookup, done := newLookup()
	defer done()
	self, err := lookup(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	started, now := wallStart(self), time.Now()
	if started.IsZero() || started.After(now) || now.Sub(started) > time.Hour {
		t.Fatalf("wall start %v of a process that runs at %v", started, now)
	}
	if !wallStart(Process{}).IsZero() {
		t.Fatal("an unknown start time must be zero")
	}
	if same, known := (Engine{}).RunsImage(os.Args[0]); same || known {
		t.Fatalf("a zero Engine answered RunsImage = %v, %v", same, known)
	}
}
