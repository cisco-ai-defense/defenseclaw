// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// The installer pins the root LaunchDaemon to the Secure Client service
// layout. Match both the running image and that managed layout. The
// projection's file and ancestors are checked again every time it is read.
var installedDarwinSecureClientQuarantineTrusted = sync.OnceValue(func() bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return false
	}
	layout, ok := managed.PinnedManagedServiceLayout()
	if !ok || layout.Home != managed.DarwinManagedInstallRoot {
		return false
	}
	executable, err := os.Executable()
	return err == nil && agentquarantine.DarwinSecureClientGatewayTrusted(executable)
})

func installedSecureClientQuarantineProjection() (agentquarantine.HookProjection, bool) {
	if !installedDarwinSecureClientQuarantineTrusted() {
		return agentquarantine.HookProjection{}, false
	}
	return agentquarantine.ReadDarwinHookProjection()
}
