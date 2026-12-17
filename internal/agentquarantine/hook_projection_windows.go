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
	if path == "" || !CanBlockHook(connector, event) {
		return false
	}
	if _, err := os.Lstat(path); err != nil {
		return false
	}
	const label = "agent quarantine projection"
	if err := managed.ValidateTrustedServiceRuntimeFilePathStrictAncestors(path, label, serviceAccount); err != nil {
		return false
	}
	raw, err := safefile.ReadRegularFileBounded(path, maxHookProjectionSize)
	return err == nil && projectionBlocks(raw, connector, event)
}
