// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import "runtime"

// unixFixtureHome is the account home a POSIX test names for an account the
// host does not have: /home/<name> on Linux, /Users/<name> on macOS. On macOS
// /home is the automounter's auto_home map, and every lookup of a missing name
// under it waits on automountd (about 16 ms an lstat on dc-mac, against
// microseconds under /Users). Tests whose calls lstat their targets spent
// minutes there: TestPowerShellToolOnPOSIXHostIsReadAsPowerShellRaiseOnly ran
// 414-469 s in the darwin gateway parts of CI runs 46219699704 and 46174318422
// (0.4 s plain on Linux), and the parts hit their 10-minute -timeout. /Users
// is where macOS keeps account homes, so the fixture stays an account home.
func unixFixtureHome(name string) string {
	if runtime.GOOS == "darwin" {
		return "/Users/" + name
	}
	return "/home/" + name
}
