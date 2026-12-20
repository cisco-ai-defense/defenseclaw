// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// The executable and SCM identity are fixed for the process. Revalidate
// projection contents and ACLs on reads so install-scoped updates and
// releases take effect without restarting the service.
var installedSecureClientQuarantineScope = sync.OnceValues(loadSecureClientQuarantineScope)

func installedSecureClientQuarantineProjection() (agentquarantine.HookProjection, bool) {
	path, serviceAccount := installedSecureClientQuarantineScope()
	return agentquarantine.ReadWindowsHookProjection(path, serviceAccount)
}

func loadSecureClientQuarantineScope() (path, serviceAccount string) {
	roots, err := winpath.TrustedEnterpriseRoots(winpath.EnterpriseProfileSecureClient)
	if err != nil {
		return "", ""
	}
	executable, err := os.Executable()
	if err != nil {
		return "", ""
	}
	path, serviceAccount = secureClientQuarantineScopeForExecutable(roots, winpath.LongName(executable))
	if path == "" {
		return "", ""
	}
	sid, err := managed.WindowsServiceAccountSID(serviceAccount)
	if err != nil {
		return "", ""
	}
	runsAsService, err := managed.WindowsCurrentProcessRunsAsService(sid)
	if err != nil || !runsAsService {
		return "", ""
	}
	return path, serviceAccount
}

// The exact installed executable selects its production or certification
// service. A caller header, service environment, and working directory
// cannot select the product's machine projection.
func secureClientQuarantineScopeForExecutable(roots winpath.EnterpriseRoots, executable string) (path, serviceAccount string) {
	bin := filepath.Dir(executable)
	if !strings.EqualFold(filepath.Base(bin), "bin") || !strings.EqualFold(filepath.Base(executable), "defenseclaw-gateway.exe") {
		return "", ""
	}
	installRoot := filepath.Dir(bin)
	service, err := winpath.EnterpriseGatewayServiceForRoot(roots, installRoot)
	if err != nil {
		return "", ""
	}
	return filepath.Join(installRoot, "quarantine", "hooks.json"), `NT SERVICE\` + service
}
