// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func TestSecureClientHookQuarantineWindowsScope(t *testing.T) {
	roots, err := winpath.EnterpriseRootsFor(winpath.EnterpriseProfileSecureClient, `C:\Program Files`, `C:\ProgramData`)
	if err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(roots.CertificationInstallBase, "c0015ec001")
	for _, test := range []struct {
		name, executable, path, account string
	}{
		{"production",
			filepath.Join(roots.InstallRoot, "bin", "defenseclaw-gateway.exe"),
			filepath.Join(roots.InstallRoot, "quarantine", "hooks.json"), `NT SERVICE\DefenseClawGateway`},
		{"certification",
			filepath.Join(cert, "bin", "defenseclaw-gateway.exe"),
			filepath.Join(cert, "quarantine", "hooks.json"), `NT SERVICE\DefenseClawCertGateway_c0015ec001`},
		{"hook executable", filepath.Join(roots.InstallRoot, "bin", "defenseclaw-hook.exe"), "", ""},
		{"nested certification", filepath.Join(cert, "other", "bin", "defenseclaw-gateway.exe"), "", ""},
		{"untrusted location", `C:\Users\user\bin\defenseclaw-gateway.exe`, "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, account := secureClientQuarantineScopeForExecutable(roots, test.executable)
			if path != test.path || account != test.account {
				t.Fatalf("scope=(%q, %q), want (%q, %q)", path, account, test.path, test.account)
			}
		})
	}
}
