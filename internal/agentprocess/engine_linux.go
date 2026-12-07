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
	"time"
)

// wallStart converts a start time in clock ticks since boot to the wall
// clock. The tick count is rounded down, so the result is never later than
// the real start.
func wallStart(p Process) time.Time {
	boot, now, ok := currentClock()
	if !ok || boot != p.Boot || p.Start <= 0 || p.Start > now {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(now-p.Start) * (time.Second / linuxClockTicks))
}

// runsImage compares path with /proc/<pid>/exe, which a stat follows to the
// inode the process runs, also after that file was renamed over or removed.
// A read error is not the same file.
func runsImage(pid int, path string) (same, known bool) {
	running, err := os.Stat(procPath(pid, "exe"))
	if err != nil {
		return false, true
	}
	file, err := os.Lstat(path)
	if err != nil {
		return false, true
	}
	return os.SameFile(running, file), true
}
