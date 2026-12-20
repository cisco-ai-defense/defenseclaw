// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

func runDarwinHookQuarantine(args []string) (handled bool, code int) {
	if len(args) == 0 || args[0] != "hook-quarantine" {
		return false, 0
	}
	return true, hookexec.RunDarwinQuarantineProbe(args[1:], os.Stdin, os.Stdout)
}
