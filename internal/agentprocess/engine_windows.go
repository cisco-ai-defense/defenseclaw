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
	"time"

	"golang.org/x/sys/windows"
)

// wallStart converts the process creation FILETIME.
func wallStart(p Process) time.Time {
	if p.Start <= 0 {
		return time.Time{}
	}
	ft := windows.Filetime{LowDateTime: uint32(p.Start), HighDateTime: uint32(p.Start >> 32)}
	return time.Unix(0, ft.Nanoseconds())
}

// runsImage is unknown here; callers compare change times with the start.
func runsImage(int, string) (same, known bool) { return false, false }
