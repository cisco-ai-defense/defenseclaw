// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

type windowsAIDQuarantineFiles struct {
	privateDir    string
	projectionDir string
	acl           managed.WindowsQuarantineACL
}

func installedAIDQuarantineStore() (agentquarantine.VerifiedDirectiveStore, error) {
	files, err := installedWindowsAIDQuarantineFiles()
	if err != nil {
		return nil, err
	}
	return agentquarantine.NewProvisionedDirectiveStore(agentquarantine.ProvisionedDirectiveFiles{
		PrivateDirectory:    files.privateDir,
		ProjectionDirectory: files.projectionDir,
		ValidateDirectory: func(path string) error {
			switch path {
			case files.privateDir:
				// PrivateProtection checks the full trusted path and ACL.
				return nil
			case files.projectionDir:
				return files.acl.ValidateDirectory(path, true)
			default:
				return fmt.Errorf("unexpected installed quarantine directory %s", path)
			}
		},
		ValidatePrivateState: func(path string) error {
			if filepath.Dir(path) != files.privateDir {
				return fmt.Errorf("unexpected installed quarantine state path %s", path)
			}
			return nil
		},
		ProtectProjection: func(path string) error {
			return files.acl.ProtectFile(path, true)
		},
		ValidateProjection: func(path string) error {
			return files.acl.ValidateFile(path, true)
		},
		WriteDurablePublished: configwrite.WriteFileDurablePublished,
		PrivateProtection: &agentquarantine.DirectivePrivateProtection{
			ValidateDirectory: func(path string) error {
				return files.acl.ValidateDirectory(path, false)
			},
			ValidateFile: files.validatePrivateFile,
			ProtectFile:  files.protectPrivateFile,
		},
	})
}

func installedAIDQuarantineReportFiles() (aidQuarantineReportFiles, error) {
	files, err := installedWindowsAIDQuarantineFiles()
	if err != nil {
		return aidQuarantineReportFiles{}, err
	}
	return aidQuarantineReportFiles{
		directory: files.privateDir,
		validateDirectory: func(path string) error {
			if path != files.privateDir {
				return fmt.Errorf("unexpected installed quarantine report directory %s", path)
			}
			return files.acl.ValidateDirectory(path, false)
		},
		validateFile: files.validatePrivateFile,
		protectFile:  files.protectPrivateFile,
	}, nil
}

func (f windowsAIDQuarantineFiles) validatePrivateFile(path string) error {
	if filepath.Dir(path) != f.privateDir {
		return fmt.Errorf("unexpected installed quarantine private path %s", path)
	}
	return f.acl.ValidateFile(path, false)
}

func (f windowsAIDQuarantineFiles) protectPrivateFile(path string) error {
	if filepath.Dir(path) != f.privateDir {
		return fmt.Errorf("unexpected installed quarantine private path %s", path)
	}
	return f.acl.ProtectFile(path, false)
}

func installedWindowsAIDQuarantineFiles() (windowsAIDQuarantineFiles, error) {
	projectionPath, account := installedSecureClientQuarantineScope()
	if projectionPath == "" || !managed.IsManagedEnterprise(managed.PinnedDeploymentMode()) {
		return windowsAIDQuarantineFiles{}, errors.New("quarantine delivery requires the installed Windows Secure Client Gateway")
	}
	roots, err := winpath.TrustedEnterpriseRoots(winpath.EnterpriseProfileSecureClient)
	if err != nil {
		return windowsAIDQuarantineFiles{}, err
	}
	projectionDir := filepath.Dir(projectionPath)
	runtimeDir, err := windowsAIDQuarantineRuntimeDirectory(roots, filepath.Dir(projectionDir))
	if err != nil {
		return windowsAIDQuarantineFiles{}, err
	}
	if !strings.EqualFold(runtimeDir, filepath.Clean(os.Getenv("DEFENSECLAW_HOME"))) ||
		!strings.EqualFold(account, os.Getenv(managed.WindowsServiceAccountEnv)) {
		return windowsAIDQuarantineFiles{}, errors.New("quarantine directories do not match the pinned Windows gateway layout")
	}
	acl, err := managed.NewWindowsQuarantineACL(account)
	if err != nil {
		return windowsAIDQuarantineFiles{}, err
	}
	if err := acl.ValidateDirectory(projectionDir, true); err != nil {
		return windowsAIDQuarantineFiles{}, fmt.Errorf("Windows Secure Client quarantine directory needs Setup provisioning: %w", err)
	}
	if err := acl.ValidateRuntimeDirectory(runtimeDir); err != nil {
		return windowsAIDQuarantineFiles{}, err
	}
	privateDir := filepath.Join(runtimeDir, "quarantine-state")
	if err := acl.CreatePrivateDirectory(privateDir); err != nil {
		return windowsAIDQuarantineFiles{}, err
	}
	return windowsAIDQuarantineFiles{privateDir: privateDir, projectionDir: projectionDir, acl: acl}, nil
}

func windowsAIDQuarantineRuntimeDirectory(roots winpath.EnterpriseRoots, installRoot string) (string, error) {
	service, err := winpath.EnterpriseGatewayServiceForRoot(roots, installRoot)
	if err != nil {
		return "", err
	}
	if service == winpath.EnterpriseGatewayServiceName {
		return filepath.Join(roots.StateRoot, "runtime"), nil
	}
	return filepath.Join(roots.CertificationStateBase, filepath.Base(installRoot), "runtime"), nil
}
