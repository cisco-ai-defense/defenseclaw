// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

const certificationGatewayExecutable = "defenseclaw-gateway.exe"

// Setup runs status from the installed gateway. Its protected installation
// and SCM registration identify the certification peer, even before Setup
// commits the deployment record. The caller's environment selects no peer.
func windowsCertificationGatewayService() (string, error) {
	executable, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Base(executable), certificationGatewayExecutable) {
		return "", nil
	}
	roots, err := hookcli.WindowsManagedLayout.Roots(winpath.EnterpriseProfileSecureClient)
	if err != nil {
		return "", nil
	}
	return certificationGatewayServiceForExecutable(executable, roots,
		managed.ValidateTrustedSecureClientHostFile, managed.ValidateTrustedInstallMarkerDir, hookcli.WindowsServiceImagePath)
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
	if err := hookcli.StandaloneGatewayServiceImageMatches(image, executable); err != nil {
		return "", fmt.Errorf("verify certification gateway service %s: %w", service, err)
	}
	return service, nil
}
