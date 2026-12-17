// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func applyNativeAgentQuarantine(opts *hookexec.Options) {
	if !opts.ManagedEnterprise || opts.ManagedStandalone || opts.ExplainUnenrolledAccount ||
		opts.ManagedRuntimeFailure != "" || opts.AuthenticatedManagedToken == nil {
		return
	}
	switch opts.Connector {
	case "claudecode", "codex":
	default:
		return
	}
	serviceName, secureClient := opts.ManagedGatewayServiceName, opts.SecureClient
	opts.AgentQuarantined = func(connector, event string) bool {
		roots, err := winpath.TrustedEnterpriseRoots(winpath.EnterpriseProfileSecureClient)
		if err != nil {
			return false
		}
		stateRoot := nativeAgentQuarantineStateRoot(roots, winpath.LongName(nativeHookExecutable()), serviceName, secureClient, WindowsServiceImagePath)
		if stateRoot == "" {
			return false
		}
		return agentquarantine.WindowsHookBlocks(filepath.Join(stateRoot, "quarantine", "hooks.json"), `NT SERVICE\`+serviceName, connector, event)
	}
}

// nativeAgentQuarantineStateRoot binds the Windows control to the authenticated
// hook installation. Certification uses a distinct service and state root and
// must never read another run's or the production installation's control.
func nativeAgentQuarantineStateRoot(roots winpath.EnterpriseRoots, executable, serviceName string, secureClient bool, serviceImage func(string) (string, error)) string {
	bin := filepath.Dir(executable)
	if !strings.EqualFold(filepath.Base(bin), "bin") || !strings.EqualFold(filepath.Base(executable), NativeHookLauncherName) {
		return ""
	}
	installRoot := filepath.Dir(bin)
	wantService, err := winpath.EnterpriseGatewayServiceForRoot(roots, installRoot)
	if err != nil || !strings.EqualFold(wantService, serviceName) {
		return ""
	}
	if strings.EqualFold(installRoot, roots.InstallRoot) {
		if secureClient {
			return roots.StateRoot
		}
		return ""
	}
	// SecureClientHost attests the production service. For a certification
	// run attest the exact run-scoped service here without changing the
	// launcher's existing profile or outage behavior.
	image, err := serviceImage(wantService)
	if err != nil || StandaloneGatewayServiceImageMatches(image, filepath.Join(bin, NativeHookGatewayName)) != nil {
		return ""
	}
	return filepath.Join(roots.CertificationStateBase, filepath.Base(installRoot))
}
