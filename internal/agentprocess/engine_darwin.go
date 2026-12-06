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

import "time"

// wallStart reads the start time, which macOS keeps in microseconds since
// the epoch.
func wallStart(p Process) time.Time {
	if p.Start <= 0 {
		return time.Time{}
	}
	return time.UnixMicro(p.Start)
}

// runsImage is unknown: the kern.procargs2 path is the string given to
// execve and does not follow a rename of the running file.
func runsImage(int, string) (same, known bool) { return false, false }
