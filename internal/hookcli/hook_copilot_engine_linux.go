// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"time"

	"golang.org/x/sys/unix"
)

// fileChangeTime returns the later of path's status change and modification
// times, without following a symlink. The kernel sets the change time on
// every write, rename or mode change, and no call sets it back.
func fileChangeTime(path string) (time.Time, bool) {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil {
		return time.Time{}, false
	}
	changed, modified := time.Unix(st.Ctim.Unix()), time.Unix(st.Mtim.Unix())
	if modified.After(changed) {
		changed = modified
	}
	return changed, true
}
