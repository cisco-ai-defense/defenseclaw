// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"os"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// WindowsHookDecision reads the protected machine projection for a supported
// managed hook. The caller derives path and serviceAccount from the attested
// install root, where users can inspect the ancestor ACLs. Zero version
// means no verified decision for the product.
func WindowsHookDecision(path, serviceAccount, connector, event string) (int, bool) {
	if !SupportsConnectorOn("windows", connector) || !CanBlockHook(connector, event) {
		return 0, false
	}
	projection, ok := ReadWindowsHookProjection(path, serviceAccount)
	if !ok || !projection.VerifiedFor(connector) {
		return 0, false
	}
	return projection.Version, projection.Blocks(connector, event)
}

// ReadWindowsHookProjection distinguishes a verified release from missing or
// untrusted state. Callers must derive the path and service from the installed
// Secure Client scope before loading the projection.
func ReadWindowsHookProjection(path, serviceAccount string) (HookProjection, bool) {
	return readInstalledHookProjection(path, func(path string) (HookProjection, bool) {
		return readWindowsHookProjectionFile(path, serviceAccount)
	})
}

func readWindowsHookProjectionFile(path, serviceAccount string) (HookProjection, bool) {
	if _, err := os.Lstat(path); err != nil {
		return HookProjection{}, false
	}
	const label = "agent quarantine projection"
	if err := managed.ValidateTrustedServiceRuntimeFilePathStrictAncestors(path, label, serviceAccount); err != nil {
		return HookProjection{}, false
	}
	raw, err := safefile.ReadRegularFileBounded(path, maxHookProjectionSize)
	if err != nil {
		return HookProjection{}, false
	}
	return decodeHookProjection(raw)
}
