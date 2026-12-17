// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func TestNativeAgentQuarantineUsesOnlyItsSecureClientInstallation(t *testing.T) {
	secure, err := winpath.EnterpriseRootsFor(winpath.EnterpriseProfileSecureClient, `C:\Program Files`, `C:\ProgramData`)
	if err != nil {
		t.Fatal(err)
	}
	standalone, err := winpath.EnterpriseRootsFor(winpath.EnterpriseProfileStandalone, `C:\Program Files`, `C:\ProgramData`)
	if err != nil {
		t.Fatal(err)
	}
	const runID = "001122aabb"
	cert := filepath.Join(secure.CertificationInstallBase, runID)
	certService, err := winpath.EnterpriseGatewayServiceForRoot(secure, cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, install, service, serviceInstall, want string
		secureClient                                 bool
	}{
		{"production", secure.InstallRoot, winpath.EnterpriseGatewayServiceName, "", filepath.Join(secure.InstallRoot, "quarantine", "hooks.json"), true},
		{"unproven production", secure.InstallRoot, winpath.EnterpriseGatewayServiceName, "", "", false},
		{"certification", cert, certService, cert, filepath.Join(cert, "quarantine", "hooks.json"), false},
		{"wrong certification service", cert, winpath.EnterpriseGatewayServiceName, secure.InstallRoot, "", true},
		{"wrong certification image", cert, certService, secure.InstallRoot, "", true},
		{"standalone", standalone.InstallRoot, winpath.EnterpriseGatewayServiceName, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := func(service string) (string, error) {
				if tc.serviceInstall == "" || service != certService {
					t.Fatalf("unexpected service image lookup %q", service)
				}
				return `"` + filepath.Join(tc.serviceInstall, "bin", NativeHookGatewayName) + `"`, nil
			}
			executable := filepath.Join(tc.install, "bin", NativeHookLauncherName)
			if got := nativeAgentQuarantinePath(secure, executable, tc.service, tc.secureClient, image); got != tc.want {
				t.Fatalf("projection path = %q, want %q", got, tc.want)
			}
		})
	}
}
