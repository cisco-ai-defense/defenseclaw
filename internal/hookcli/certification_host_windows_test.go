// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookcli

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func TestCertificationGatewayServiceBindsToProtectedInstallAndSCM(t *testing.T) {
	const scope = "f012345678"
	roots, err := winpath.EnterpriseRootsFor(winpath.EnterpriseProfileSecureClient, `C:\Program Files`, `C:\ProgramData`)
	if err != nil {
		t.Fatal(err)
	}
	installRoot := filepath.Join(roots.CertificationInstallBase, scope)
	executable := filepath.Join(installRoot, "bin", certificationGatewayExecutable)
	marker := filepath.Join(installRoot, "secure-client.install")
	wantService := "DefenseClawCertGateway_" + scope
	quotedImage := `"` + executable + `"`
	wrongScopeImage := `"` + filepath.Join(roots.CertificationInstallBase, "f112345678", "bin", certificationGatewayExecutable) + `"`
	trustFailure := errors.New("trust proof unavailable")
	for _, tc := range []struct {
		name              string
		path              string
		image             string
		gatewayError      error
		markerError       error
		serviceImageError error
		want              string
		wantError         bool
		wantQueries       int
	}{
		{name: "trusted scope selects its SCM service", path: executable, image: quotedImage, want: wantService, wantQueries: 1},
		{name: "default production peer", path: filepath.Join(roots.InstallRoot, "bin", certificationGatewayExecutable)},
		{name: "copied executable", path: filepath.Join(`C:\Users\test\DefenseClaw-Cert`, scope, "bin", certificationGatewayExecutable)},
		{name: "renamed executable", path: filepath.Join(installRoot, "bin", "alternate.exe")},
		{name: "malformed scope", path: filepath.Join(roots.CertificationInstallBase, "too-short", "bin", certificationGatewayExecutable)},
		{name: "untrusted gateway", path: executable, gatewayError: trustFailure, wantError: true},
		{name: "untrusted marker", path: executable, markerError: trustFailure, wantError: true},
		{name: "SCM query fails", path: executable, serviceImageError: trustFailure, wantError: true, wantQueries: 1},
		{name: "SCM image from other scope", path: executable, image: wrongScopeImage, wantError: true, wantQueries: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queries := 0
			got, err := certificationGatewayServiceForExecutable(tc.path, roots, func(path, _ string) error {
				if path != executable {
					t.Fatalf("gateway proof path = %q, want %q", path, executable)
				}
				return tc.gatewayError
			}, func(path, _ string) error {
				if path != marker {
					t.Fatalf("marker proof path = %q, want %q", path, marker)
				}
				return tc.markerError
			}, func(name string) (string, error) {
				queries++
				if name != wantService {
					t.Fatalf("queried service = %q, want %q", name, wantService)
				}
				return tc.image, tc.serviceImageError
			})
			if got != tc.want || (err != nil) != tc.wantError || queries != tc.wantQueries {
				t.Fatalf("service = %q, error = %v, SCM queries = %d; want %q, error present = %t, SCM queries = %d", got, err, queries, tc.want, tc.wantError, tc.wantQueries)
			}
		})
	}
}
