// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hookcli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/productlayout"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

const certificationGatewayExecutable = "defenseclaw-gateway.exe"

// WindowsSecureClientCertificationGatewayService identifies a running
// certification gateway image for Setup probes and Guardian policy renders.
// The protected installation and SCM registration prove the scope before
// Setup commits its deployment record.
func WindowsSecureClientCertificationGatewayService() (string, error) {
	executable, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Base(executable), certificationGatewayExecutable) {
		return "", nil
	}
	installRoot := filepath.Dir(filepath.Dir(executable))
	if !strings.EqualFold(filepath.Base(filepath.Dir(installRoot)), productlayout.WindowsCertificationFolder) {
		return "", nil
	}
	roots, err := WindowsManagedLayout.Roots(winpath.EnterpriseProfileSecureClient)
	if err != nil {
		return "", nil
	}
	return certificationGatewayServiceForExecutable(executable, roots,
		managed.ValidateTrustedSecureClientHostFile, managed.ValidateTrustedCertificationInstallMarkerDir, WindowsServiceImagePath)
}

func certificationGatewayServiceForExecutable(
	executable string,
	roots winpath.EnterpriseRoots,
	trustedGateway, trustedMarker func(path, label string) error,
	serviceImage func(name string) (string, error),
) (string, error) {
	bin := winpath.EnterpriseInstallBinOf(executable)
	if bin == "" || !strings.EqualFold(executable, filepath.Join(bin, certificationGatewayExecutable)) {
		return "", nil
	}
	installRoot := filepath.Dir(bin)
	service, err := winpath.EnterpriseGatewayServiceForRoot(roots, installRoot)
	if err != nil || service == winpath.EnterpriseGatewayServiceName {
		return "", nil
	}
	if err := trustedGateway(executable, "Secure Client certification gateway"); err != nil {
		return "", err
	}
	marker := filepath.Join(installRoot, "secure-client.install")
	if err := trustedMarker(marker, "Secure Client certification install marker"); err != nil {
		return "", err
	}
	image, err := serviceImage(service)
	if err != nil {
		return "", fmt.Errorf("query certification gateway service %s: %w", service, err)
	}
	if err := StandaloneGatewayServiceImageMatches(image, executable); err != nil {
		return "", fmt.Errorf("verify certification gateway service %s: %w", service, err)
	}
	return service, nil
}
