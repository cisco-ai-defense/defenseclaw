// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"sync"
	"testing"
)

func TestLazyTablesConcurrentRace(t *testing.T) {
	cmds := []string{
		"tar -xf archive.tar --strip-components=1",
		"cp /tmp/a /tmp/b && rm -f /tmp/c",
		"shopt -s dotglob && cat ~/.ssh/config",
		"python3 -c \"import os; os.symlink(/a, /b)\"",
		"Get-Content C:\\Users\\alice\\.ssh\\id_rsa",
		"mklink /H C:\\tmp\\a C:\\tmp\\b",
	}

	baseline := make([]Grade, len(cmds))
	for i, c := range cmds {
		baseline[i] = LateCallGrade(c, "/work", "/home/alice")
	}

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if len(perlWindowsFlags()) == 0 || len(tminTables()) == 0 {
				errs <- "lazy tables unexpectedly empty"
				return
			}
			for i, c := range cmds {
				if got := LateCallGrade(c, "/work", "/home/alice"); got != baseline[i] {
					errs <- "concurrent LateCallGrade mismatch"
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}
