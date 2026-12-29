// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const persistedStateName = "directive-state-v1.json"

// ProvisionedDirectiveFiles binds the store to the authorized platform's
// preprovisioned machine directories. ValidateDirectory and both file validators
// must enforce the installed owner and ancestor permissions and ACLs. The store
// also checks private permissions on state. ProtectProjection sets the hook's
// permissions on a temporary file before publication. These paths and callbacks
// are install-bound capabilities supplied by the trusted lifecycle, never by a
// directive or its transport. WriteDurablePublished must run publish on a
// temporary file before atomically replacing the destination, preserve the
// destination on callback failure, and flush the file and replacement before
// returning success. The installed writer can use configwrite.WriteFileDurablePublished.
type ProvisionedDirectiveFiles struct {
	PrivateDirectory      string
	ProjectionDirectory   string
	ValidateDirectory     func(string) error
	ValidatePrivateState  func(string) error
	ProtectProjection     func(string) error
	ValidateProjection    func(string) error
	PrivateProtection     *DirectivePrivateProtection
	WriteDurablePublished func(path string, data []byte, mode os.FileMode, publish func(tmp string) error) error
}

// DirectivePrivateProtection binds private state to a platform's installed
// service permissions. The default uses the platform's safefile permissions.
type DirectivePrivateProtection struct {
	ValidateDirectory func(string) error
	ValidateFile      func(string) error
	ProtectFile       func(string) error
}

// NewProvisionedDirectiveStore binds fixed state and projection filenames in
// two existing installed directories. It creates no directories or trust policy.
func NewProvisionedDirectiveStore(binding ProvisionedDirectiveFiles) (VerifiedDirectiveStore, error) {
	if !filepath.IsAbs(binding.PrivateDirectory) || !filepath.IsAbs(binding.ProjectionDirectory) ||
		filepath.Clean(binding.PrivateDirectory) == filepath.Clean(binding.ProjectionDirectory) {
		return nil, errors.New("distinct absolute provisioned quarantine directories are required")
	}
	if binding.ValidateDirectory == nil || binding.ValidatePrivateState == nil ||
		binding.ProtectProjection == nil || binding.ValidateProjection == nil {
		return nil, errors.New("installed quarantine ownership policy is required")
	}
	if binding.WriteDurablePublished == nil {
		return nil, errors.New("installed durable quarantine writer is required")
	}
	privateProtection := DirectivePrivateProtection{
		ValidateDirectory: safefile.ValidatePrivateDirectory,
		ValidateFile:      safefile.ValidatePrivateFile,
		ProtectFile:       safefile.ProtectFile,
	}
	if binding.PrivateProtection != nil {
		privateProtection = *binding.PrivateProtection
		if privateProtection.ValidateDirectory == nil || privateProtection.ValidateFile == nil || privateProtection.ProtectFile == nil {
			return nil, errors.New("complete installed private quarantine permissions are required")
		}
	}
	files := protectedApplyFiles{
		privateDir: binding.PrivateDirectory, projectionDir: binding.ProjectionDirectory,
		validateDirectory: binding.ValidateDirectory, validatePrivateState: binding.ValidatePrivateState,
		protectProjection: binding.ProtectProjection, validateProjection: binding.ValidateProjection,
		privateProtection:     privateProtection,
		writeDurablePublished: binding.WriteDurablePublished,
	}
	if err := files.checkPrivateDirectory(); err != nil {
		return nil, err
	}
	if err := files.validateDirectory(files.projectionDir); err != nil {
		return nil, err
	}
	return files, nil
}

type protectedApplyFiles struct {
	privateDir            string
	projectionDir         string
	validateDirectory     func(string) error
	validatePrivateState  func(string) error
	protectProjection     func(string) error
	validateProjection    func(string) error
	privateProtection     DirectivePrivateProtection
	writeDurablePublished func(path string, data []byte, mode os.FileMode, publish func(tmp string) error) error
}

func (files protectedApplyFiles) checkPrivateDirectory() error {
	if err := files.validateDirectory(files.privateDir); err != nil {
		return err
	}
	return files.privateProtection.ValidateDirectory(files.privateDir)
}

func (files protectedApplyFiles) checkPrivateState(path string) error {
	if err := files.privateProtection.ValidateFile(path); err != nil {
		return err
	}
	return files.validatePrivateState(path)
}

func (files protectedApplyFiles) LoadState() ([]byte, error) {
	if err := files.checkPrivateDirectory(); err != nil {
		return nil, err
	}
	path := filepath.Join(files.privateDir, persistedStateName)
	if err := files.checkPrivateState(path); err != nil {
		return nil, err
	}
	return safefile.ReadRegularFileBounded(path, maxPersistedStateSize)
}

func (files protectedApplyFiles) WriteState(data []byte) error {
	if len(data) > maxPersistedStateSize {
		return errors.New("quarantine state exceeds its size bound")
	}
	if err := files.checkPrivateDirectory(); err != nil {
		return err
	}
	path := filepath.Join(files.privateDir, persistedStateName)
	return files.writeDurablePublished(path, data, 0o600, func(candidate string) error {
		if err := files.privateProtection.ProtectFile(candidate); err != nil {
			return err
		}
		return files.checkPrivateState(candidate)
	})
}

func (files protectedApplyFiles) PublishProjection(projection HookProjection) error {
	if err := files.validateDirectory(files.projectionDir); err != nil {
		return err
	}
	data, err := json.Marshal(projection)
	if err != nil {
		return err
	}
	protectAndValidate := func(candidate string) error {
		if err := files.protectProjection(candidate); err != nil {
			return err
		}
		return files.validateProjection(candidate)
	}
	return files.writeDurablePublished(filepath.Join(files.projectionDir, HookProjectionName), data, 0o644, protectAndValidate)
}

func (files protectedApplyFiles) ReadProjection() (HookProjection, error) {
	if err := files.validateDirectory(files.projectionDir); err != nil {
		return HookProjection{}, err
	}
	return files.readProjectionFile(filepath.Join(files.projectionDir, HookProjectionName))
}

func (files protectedApplyFiles) HasExistingProjection() (bool, error) {
	if err := files.validateDirectory(files.projectionDir); err != nil {
		return false, err
	}
	for _, name := range []string{HookProjectionName, LegacyHookProjectionName} {
		path := filepath.Join(files.projectionDir, name)
		if _, err := os.Lstat(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		// Even a malformed or untrusted file requires explicit recovery. A
		// read error cannot establish that this is an empty installation.
		if _, err := files.readProjectionFile(path); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

func (files protectedApplyFiles) readProjectionFile(path string) (HookProjection, error) {
	if err := files.validateProjection(path); err != nil {
		return HookProjection{}, err
	}
	data, err := safefile.ReadRegularFileBounded(path, maxHookProjectionSize)
	if err != nil {
		return HookProjection{}, err
	}
	projection, ok := decodeHookProjection(data)
	if !ok {
		return HookProjection{}, errors.New("invalid persisted quarantine projection")
	}
	return projection, nil
}
