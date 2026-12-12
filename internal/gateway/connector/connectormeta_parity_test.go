// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/connectormeta"
)

func TestConnectorMetaBuiltinNamesParity(t *testing.T) {
	for _, conn := range newBuiltinConnectors() {
		if !connectormeta.IsKnownBuiltinConnector(conn.Name()) {
			t.Errorf("connectormeta.IsKnownBuiltinConnector(%q) = false, want true", conn.Name())
		}
	}
	if connectormeta.IsKnownBuiltinConnector("unknown-plugin-connector") {
		t.Error("connectormeta.IsKnownBuiltinConnector(unknown) = true, want false")
	}
}
