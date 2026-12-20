// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"os"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// WindowsHookBlocks reads the protected machine projection for a supported
// managed hook. The caller derives path and serviceAccount from the attested
// install root, where users can inspect the ancestor ACLs. The private
// machine state root isn't part of the launcher read path.
func WindowsHookBlocks(path, serviceAccount, connector, event string) bool {
	if !CanBlockHook(connector, event) {
		return false
	}
	projection, ok := ReadWindowsHookProjection(path, serviceAccount)
	return ok && projection.Blocks(connector, event)
}

// ReadWindowsHookProjection distinguishes a verified release from missing or
// untrusted state. Callers must derive the path and service from the installed
// Secure Client scope before loading the projection.
func ReadWindowsHookProjection(path, serviceAccount string) (HookProjection, bool) {
	if path == "" {
		return HookProjection{}, false
	}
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
