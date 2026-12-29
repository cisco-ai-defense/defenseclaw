// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
)

// WindowsQuarantineACL binds the quarantine writer to the installed gateway
// SID. The service uses a restricted token, so SYSTEM access alone is not
// sufficient for it to write, even when SYSTEM is its token user.
type WindowsQuarantineACL struct {
	serviceSID *windows.SID
}

func NewWindowsQuarantineACL(serviceAccount string) (WindowsQuarantineACL, error) {
	sid, err := windowsVirtualServiceSID(serviceAccount)
	if err != nil {
		return WindowsQuarantineACL{}, err
	}
	owner, err := WindowsCurrentProcessOwnerSID()
	if err != nil {
		return WindowsQuarantineACL{}, err
	}
	if owner == nil || !owner.Equals(sid) {
		return WindowsQuarantineACL{}, errors.New("quarantine write requires the exact Windows gateway service owner")
	}
	return WindowsQuarantineACL{serviceSID: sid}, nil
}

// ValidateRuntimeDirectory checks the installed state parent or an installed
// quarantine directory with no advisory verdicts for ancestor permissions.
func (p WindowsQuarantineACL) ValidateRuntimeDirectory(path string) error {
	return validateTrustedWindowsRuntimeDirWith(path, "quarantine directory", p.serviceSID, windowsTrustStrictLeaf, windowsStrictAncestorScope)
}

// ValidateDirectory requires the ACL stamped by Setup for the shared
// projection directory, or the exact private ACL used for revision state.
func (p WindowsQuarantineACL) ValidateDirectory(path string, public bool) error {
	if err := p.ValidateRuntimeDirectory(path); err != nil {
		return err
	}
	return p.validateObject(path, true, public)
}

func (p WindowsQuarantineACL) ValidateFile(path string, public bool) error {
	if err := p.trustedFile(path); err != nil {
		return err
	}
	return p.validateObject(path, false, public)
}

// CreatePrivateDirectory creates only the leaf with its final DACL in place.
// A preexisting object, including a concurrent winner, is only validated.
func (p WindowsQuarantineACL) CreatePrivateDirectory(path string) error {
	descriptor, err := windows.SecurityDescriptorFromString(p.spec(true, false).canonicalSDDL())
	if err != nil {
		return err
	}
	name, err := winpath.UTF16Ptr(path)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	err = windows.CreateDirectory(name, &attributes)
	runtime.KeepAlive(descriptor)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return p.ValidateDirectory(path, false)
}

// ProtectFile sets the final DACL on the durable writer's unpublished
// temporary file. The file must be owned by this gateway and single-linked.
func (p WindowsQuarantineACL) ProtectFile(path string, public bool) error {
	if err := p.trustedFile(path); err != nil {
		return err
	}
	handle, err := openCanonicalObjectShared(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	if err := checkCanonicalStructure(handle, path, ObjectInstallFile); err != nil {
		return err
	}
	actual, err := readObjectDescriptor(handle)
	if err != nil {
		return err
	}
	if actual.Owner != p.serviceSID.String() {
		return errors.New("quarantine publication candidate is not owned by the gateway")
	}
	spec := p.spec(false, public)
	if actual.Protected && matchesCanonicalForm(actual, spec) {
		return nil
	}
	descriptor, err := windows.SecurityDescriptorFromString(spec.canonicalSDDL())
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	err = windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	runtime.KeepAlive(descriptor)
	return err
}

func (p WindowsQuarantineACL) trustedFile(path string) error {
	return validateTrustedWindowsFilePath(path, "quarantine file", p.serviceSID, windowsTrustStrictLeaf, windowsStrictAncestorScope)
}

func (p WindowsQuarantineACL) validateObject(path string, directory, public bool) error {
	handle, err := openCanonicalObject(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	kind := ObjectInstallFile
	if directory {
		kind = ObjectInstallDirectory
	}
	if err := checkCanonicalStructure(handle, path, kind); err != nil {
		return err
	}
	actual, err := readObjectDescriptor(handle)
	if err != nil {
		return err
	}
	if actual.NullDACL || !actual.Protected || !matchesCanonicalForm(actual, p.spec(directory, public)) {
		return fmt.Errorf("noncanonical quarantine ACL at %s", path)
	}
	return nil
}

func (p WindowsQuarantineACL) spec(directory, public bool) canonicalSpec {
	flags := uint8(0)
	if directory {
		flags = aceFlagObjectInherit | aceFlagContainerInherit
	}
	owner := p.serviceSID.String()
	entries := []canonicalACE{
		{SID: sidLocalSystem, Mask: maskFullControl, Flags: flags},
		{SID: sidAdministrators, Mask: maskFullControl, Flags: flags},
		{SID: owner, Mask: maskModify, Flags: flags},
	}
	if public {
		entries = append(entries, canonicalACE{SID: sidUsers, Mask: maskReadAndExecute, Flags: flags})
		if directory {
			owner = sidAdministrators
		}
	}
	return canonicalSpec{Forms: []canonicalForm{{Owner: owner, ACEs: entries}}}
}
