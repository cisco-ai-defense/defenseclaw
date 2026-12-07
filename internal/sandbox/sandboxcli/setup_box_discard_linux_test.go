// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
)

func TestBoxSetupDiscardRecoveryPreservesLaterConfig(t *testing.T) {
	registerBoxRunsForTest(t)
	a, configPath, dataDir, sandboxDir := boxDiscardRecoveryFixture(t)
	stage := filepath.Join(sandboxDir, ".box-stage-after-discard")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	const binary = "pinned replacement"
	if err := os.WriteFile(filepath.Join(stage, "box"), []byte(binary), 0o700); err != nil {
		t.Fatal(err)
	}
	a.boxStage = func(context.Context, string, string, string) (string, error) { return stage, nil }
	a.boxPinnedFiles = func(string, string) (map[string]string, error) {
		return map[string]string{"box": fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))}, nil
	}
	if err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true}); err != nil {
		t.Fatal(err)
	}
	pending, err := boxsetup.Pending(boxsetup.Input{ConfigPath: configPath, DataDir: dataDir})
	if err != nil || pending {
		t.Fatalf("successful reinstall left Box pending: pending=%v err=%v", pending, err)
	}
}
