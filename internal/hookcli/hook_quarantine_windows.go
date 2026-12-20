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
	if !agentquarantine.SupportsConnectorOn("windows", opts.Connector) {
		return
	}
	serviceName, secureClient := opts.ManagedGatewayServiceName, opts.SecureClient
	if secureClient && strings.EqualFold(strings.TrimSpace(opts.Connector), "claudecode") {
		opts.ManagedCursorBridge = func() bool {
			cursor, err := enterpriseManagedRuntimeResolver(nativeHookExecutable(), "cursor")
			return err == nil && cursor.PolicyActive && cursor.Registered &&
				strings.EqualFold(cursor.GatewayServiceName, serviceName) &&
				validEnterpriseManagedRuntimeGenerationID(cursor.GenerationID) && strings.TrimSpace(cursor.ScopedToken) != ""
		}
	}
	opts.AgentQuarantined = func(connector, event string) (int, bool) {
		roots, err := winpath.TrustedEnterpriseRoots(winpath.EnterpriseProfileSecureClient)
		if err != nil {
			return 0, false
		}
		path := nativeAgentQuarantinePath(roots, winpath.LongName(nativeHookExecutable()), serviceName, secureClient, WindowsServiceImagePath)
		return agentquarantine.WindowsHookDecision(path, `NT SERVICE\`+serviceName, connector, event)
	}
}

// nativeAgentQuarantinePath binds the projection to the authenticated
// install and service. Standard users can inspect the install ancestors
// without opening the installation's private state root. Each certification
// run has its own projection under its exact install root.
func nativeAgentQuarantinePath(roots winpath.EnterpriseRoots, executable, serviceName string, secureClient bool, serviceImage func(string) (string, error)) string {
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
		if !secureClient {
			return ""
		}
	} else {
		// SecureClientHost attests the production service. For a certification
		// run attest the exact run-scoped service here without changing the
		// launcher's existing profile or outage behavior.
		image, err := serviceImage(wantService)
		if err != nil || StandaloneGatewayServiceImageMatches(image, filepath.Join(bin, NativeHookGatewayName)) != nil {
			return ""
		}
	}
	return filepath.Join(installRoot, "quarantine", agentquarantine.LegacyHookProjectionName)
}
