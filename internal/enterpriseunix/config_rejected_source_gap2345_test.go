// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// TestGAP2345RefusedConfigFileNamesTheFileAndTheRun: after a refused
// ensure --config of a typo file, status said "the config.yaml edit rejected
// at <ts> is not applied" with <ts> the last apply's time, although nobody
// edited config.yaml. It names the --config file and the refused run's time
// and says config.yaml was not changed; a good ensure --config clears it.
func TestGAP2345RefusedConfigFileNamesTheFileAndTheRun(t *testing.T) {
	h := newTestHost(t, "darwin")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
	good := writeTempConfig(t, []byte(h.read(h.env.Layout.ConfigPath)))
	source := writeTempConfig(t, []byte("config_version: [not, valid\n"))
	if refused := h.run(Options{Action: ActionEnsure, ConfigFile: source}); refused.OK {
		t.Fatal("the invalid config was accepted")
	}
	status := h.run(Options{Action: ActionStatus})
	message := messagesOf(status.Warnings, enterprisestatus.CodeConfigRejected)
	if !strings.Contains(message, "ensure --config "+source) || !strings.Contains(message, "config.yaml was not changed") ||
		strings.Contains(message, "config.yaml edit rejected") {
		t.Fatalf("config_rejected after a refused --config: %q", message)
	}
	requireOK(t, h.run(Options{Action: ActionEnsure, ConfigFile: good}))
	if _, err := os.Stat(filepath.Join(h.env.P(h.env.Layout.LifecycleDir), "rejected-config.source")); !os.IsNotExist(err) {
		t.Fatalf("rejected-config.source kept after a good --config: %v", err)
	}
	if after := messagesOf(h.run(Options{Action: ActionStatus}).Warnings, enterprisestatus.CodeConfigRejected); after != "" {
		t.Fatalf("config_rejected after a good --config: %q", after)
	}
}
