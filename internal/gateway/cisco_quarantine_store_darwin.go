// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

const (
	darwinQuarantinePrivateDirectory    = managed.DarwinManagedInstallRoot + "/quarantine-state"
	darwinQuarantineProjectionDirectory = agentquarantine.DarwinHookProjectionDirectory
)

func installedAIDQuarantineStore() (agentquarantine.VerifiedDirectiveStore, error) {
	if !installedDarwinSecureClientQuarantineTrusted() {
		return nil, errors.New("quarantine delivery requires the installed macOS Secure Client Gateway")
	}
	if err := provisionDarwinQuarantineDirectory(darwinQuarantinePrivateDirectory, 0o700); err != nil {
		return nil, err
	}
	if err := provisionDarwinQuarantineDirectory(darwinQuarantineProjectionDirectory, 0o755); err != nil {
		return nil, err
	}
	return agentquarantine.NewProvisionedDirectiveStore(agentquarantine.ProvisionedDirectiveFiles{
		PrivateDirectory:    darwinQuarantinePrivateDirectory,
		ProjectionDirectory: darwinQuarantineProjectionDirectory,
		ValidateDirectory: func(path string) error {
			switch path {
			case darwinQuarantinePrivateDirectory:
				return validateDarwinQuarantineObject(path, managed.ObjectStateDirectory, 0o700)
			case darwinQuarantineProjectionDirectory:
				return validateDarwinQuarantineObject(path, managed.ObjectInstallDirectory, 0o755)
			default:
				return fmt.Errorf("unexpected installed quarantine directory %s", path)
			}
		},
		ValidatePrivateState: func(path string) error {
			return validateDarwinQuarantineObject(path, managed.ObjectRuntimeSecretFile, 0o600)
		},
		ProtectProjection: func(candidate string) error {
			// The durable writer passes its newly created file in the secure
			// projection directory, before publication.
			return os.Chmod(candidate, 0o644)
		},
		ValidateProjection: func(path string) error {
			return validateDarwinQuarantineObject(path, managed.ObjectInstallFile, 0o644)
		},
		WriteDurablePublished: configwrite.WriteFileDurablePublished,
	})
}

func installedAIDQuarantineReportFiles() (aidQuarantineReportFiles, error) {
	if !installedDarwinSecureClientQuarantineTrusted() {
		return aidQuarantineReportFiles{}, errors.New("quarantine reporting requires the installed macOS Secure Client Gateway")
	}
	if err := provisionDarwinQuarantineDirectory(darwinQuarantinePrivateDirectory, 0o700); err != nil {
		return aidQuarantineReportFiles{}, err
	}
	return aidQuarantineReportFiles{
		directory: darwinQuarantinePrivateDirectory,
		validateDirectory: func(path string) error {
			if path != darwinQuarantinePrivateDirectory {
				return fmt.Errorf("unexpected installed quarantine report directory %s", path)
			}
			return validateDarwinQuarantineObject(path, managed.ObjectStateDirectory, 0o700)
		},
		validateFile: func(path string) error {
			if filepath.Dir(path) != darwinQuarantinePrivateDirectory {
				return fmt.Errorf("unexpected installed quarantine report file %s", path)
			}
			return validateDarwinQuarantineObject(path, managed.ObjectRuntimeSecretFile, 0o600)
		},
	}, nil
}

func provisionDarwinQuarantineDirectory(path string, mode os.FileMode) error {
	parent := filepath.Dir(path)
	if !agentquarantine.DarwinQuarantinePathTrusted(parent, true) {
		return fmt.Errorf("untrusted quarantine parent %s", parent)
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := createDarwinQuarantineDirectory(parent, path, mode); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := validateDarwinQuarantineObject(path, managed.ObjectStateDirectory, mode); err != nil {
		return err
	}
	// Flush on retry too, in case publication succeeded before a flush failed.
	if err := configwrite.SyncDir(parent); err != nil {
		return fmt.Errorf("flush quarantine parent %s: %w", parent, err)
	}
	return nil
}

func createDarwinQuarantineDirectory(parent, path string, mode os.FileMode) error {
	staged, err := os.MkdirTemp(parent, ".quarantine-*")
	if err != nil {
		return fmt.Errorf("stage quarantine directory: %w", err)
	}
	defer os.Remove(staged)
	if err := os.Chmod(staged, mode); err != nil {
		return fmt.Errorf("set quarantine directory permissions %s: %w", staged, err)
	}
	if err := validateDarwinQuarantineObject(staged, managed.ObjectStateDirectory, mode); err != nil {
		return err
	}
	if err := configwrite.SyncDir(staged); err != nil {
		return fmt.Errorf("flush staged quarantine directory: %w", err)
	}
	// Never replace an existing entry. The caller validates the winner if
	// provisioning raced with another trusted process.
	if err := unix.RenamexNp(staged, path, unix.RENAME_EXCL); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("publish quarantine directory %s: %w", path, err)
	}
	return nil
}

func validateDarwinQuarantineObject(path string, kind managed.ObjectKind, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !agentquarantine.DarwinQuarantinePathTrusted(path, kind.Directory()) || info.Mode().Perm() != mode {
		return fmt.Errorf("untrusted quarantine permissions or ownership at %s", path)
	}
	// A read-only ACL can expose private state even with mode 0600 or 0700.
	// Require the existing canonical no-ACL form on each store object.
	assessment, err := managed.AssessCanonical(path, kind, managed.CanonicalOptions{UnixMode: mode, Quiet: true})
	if err != nil {
		return err
	}
	if assessment.Outcome != managed.CanonicalOK {
		return fmt.Errorf("noncanonical quarantine object %s (%s): %v", path, assessment.Outcome, assessment.Drift)
	}
	return nil
}
