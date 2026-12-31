// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

func TestCodexNativeReviewRollbackRestoresPublishedRegistration(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS per-user Codex registration")
	}
	for _, test := range []struct {
		name        string
		priorNative bool
	}{
		{name: "failed enable restores ordinary"},
		{name: "failed disable restores native", priorNative: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("CODEX_HOME", filepath.Join(root, "codex"))
			previousConfig := connector.CodexConfigPathOverride
			connector.CodexConfigPathOverride = filepath.Join(root, "codex", "config.toml")
			t.Cleanup(func() { connector.CodexConfigPathOverride = previousConfig })
			launcher := filepath.Join(root, "bin", "defenseclaw-gateway")
			t.Cleanup(connector.PinNativeHookExecutableForTest(launcher))
			ordinary := connector.SetupOpts{
				DataDir: filepath.Join(root, "defenseclaw"), APIAddr: "127.0.0.1:18970",
				HookContractID: "codex-hooks-v4", AgentVersion: "0.180.0-alpha.5.1",
			}
			const team = "TEAM123456"
			command, err := connector.BuildCodexNativeReviewHookCommand(launcher, team, ordinary.DataDir, ordinary.APIAddr)
			if err != nil {
				t.Fatal(err)
			}
			native := ordinary
			native.CodexNativeReview = &connector.CodexNativeReviewSetup{TeamID: team, HookCommand: command}
			prior, next := ordinary, native
			if test.priorNative {
				prior, next = native, ordinary
			}
			conn := connector.NewCodexConnector()
			install := func(opts connector.SetupOpts) {
				t.Helper()
				if err := conn.Setup(t.Context(), opts); err != nil {
					t.Fatal(err)
				}
				if err := verifyEffectiveHookRegistration(opts, conn); err != nil {
					t.Fatal(err)
				}
				if err := publishFreshHookRegistrationEvidence(opts, conn); err != nil {
					t.Fatal(err)
				}
			}
			install(prior)
			if err := connector.SaveActiveConnectors(ordinary.DataDir, []string{conn.Name()}); err != nil {
				t.Fatal(err)
			}
			transaction, err := captureSingleConnectorRollbackAuthority(next, conn)
			if err != nil {
				t.Fatal(err)
			}
			if test.priorNative {
				changed := next
				changed.APIAddr = "127.0.0.1:18971"
				if _, err := captureSingleConnectorRollbackAuthority(changed, conn); err == nil {
					t.Fatal("an unreproducible prior gateway endpoint was accepted")
				}
			}
			install(next)
			if err := rollbackMultiConnectorPublication(t.Context(), transaction); err != nil {
				t.Fatal(err)
			}
			if err := verifyEffectiveHookRegistration(prior, conn); err != nil {
				t.Fatal(err)
			}
			if present, err := connector.OwnedHooksPresent(conn, next); err != nil || present {
				t.Fatalf("failed setup posture still present: %t, %v", present, err)
			}
			lock := connector.LoadHookContractLockEntry(prior.DataDir, conn.Name())
			if lock.RegistrationPosture == nil || connector.CodexNativeReviewPostureMatches(lock.RegistrationPosture, native.CodexNativeReview) != test.priorNative {
				t.Fatal("the rollback did not restore the previous lock posture")
			}
		})
	}
}
