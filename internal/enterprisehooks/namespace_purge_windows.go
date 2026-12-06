//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/processutil"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
)

const (
	windowsNamespacePurgeMaxDescriptorSize = 64 * 1024
	windowsNamespacePurgeACLHeaderSize     = 8
	windowsNamespacePurgeCertRunIDLength   = 10
	windowsNamespacePurgeAFUnixTag         = 0x80000023
)

var (
	windowsNamespacePurgeRootScope        = validateWindowsNamespacePurgeProductionRoot
	windowsNamespacePurgeStateRootScope   = validateWindowsNamespacePurgeProductionStateRoot
	windowsNamespacePurgeInstallRootScope = validateWindowsNamespacePurgeProductionInstallRoot
	windowsNamespacePurgeAncestorTrust    = func(path string) error {
		return managed.ValidateTrustedDirectoryAncestor(path, "namespace cleanup parent")
	}
	// Tests substitute an already-pinned in-tree identity to prove that purge
	// refuses to remove the executable inode that is performing the cleanup.
	// Production always resolves and pins the current executable itself.
	windowsNamespacePurgeExecutable = openWindowsNamespacePurgeExecutable
	// Tests use this seam to create a competing name after every pre-existing
	// inode has been pinned. Production leaves it nil.
	windowsNamespacePurgePostPin func(string) error
	// Tests use the node-aware seam to prove the final file link-count check.
	// Production leaves it nil.
	windowsNamespacePurgePostValidation func(*windowsNamespacePurgeNode) error
	// How long one purge waits, in total, for other programs to close what
	// it must open with no sharing. A scanner, an indexer or a hash check
	// opens a product file for a moment, and the printed FORCE uninstall
	// failed on such a reader of defenseclaw-hook.exe with every service
	// stopped (GAP-0848). The open still demands exclusive access, so a
	// program that keeps the file open still refuses the purge, by its full
	// path. Tests shorten it.
	windowsNamespacePurgeSharingWait = 30 * time.Second
	windowsNamespacePurgeSharingPoll = 50 * time.Millisecond
)

type windowsNamespacePurgeDescriptorSet struct {
	directories []*windows.SECURITY_DESCRIPTOR
	files       []*windows.SECURITY_DESCRIPTOR
	// inheritedDirectories and inheritedFiles are what an object a killed
	// first install created under the canonical install root carries before
	// the install gave it its own protected DACL: not protected, and only
	// the ACEs it inherited from that root. Matched by owner (SYSTEM or
	// Administrators, whichever ran Setup), control bits and the exact DACL;
	// the primary group, which grants nothing in an access check, is
	// ignored (p0-round:GAP-1587). Set for the standalone profile only, and
	// accepted below the root only (p0-round:GAP-1365); a Secure Client
	// purge keeps the canonical shapes alone.
	inheritedDirectories []*windows.SECURITY_DESCRIPTOR
	inheritedFiles       []*windows.SECURITY_DESCRIPTOR
	quarantine           *windows.SECURITY_DESCRIPTOR
	adminFile            *windows.SECURITY_DESCRIPTOR
}

type windowsNamespacePurgeNode struct {
	parent          windows.Handle
	name            string
	label           string
	handle          windows.Handle
	directory       bool
	identity        string
	allowUnixSocket bool
	names           map[string]struct{}
	children        []*windowsNamespacePurgeNode
}

func (node *windowsNamespacePurgeNode) close() {
	if node == nil {
		return
	}
	for _, child := range node.children {
		child.close()
	}
	if node.handle != 0 {
		_ = windows.CloseHandle(node.handle)
		node.handle = 0
	}
}

type windowsNamespacePurgeBudget struct {
	entries int
	// sharingDeadline ends the wait for other programs to close an entry
	// (openWindowsNamespacePurgeExclusive). It is set at the first sharing
	// violation, so one purge waits windowsNamespacePurgeSharingWait at most.
	sharingDeadline time.Time
}

// PurgeWindowsNamespaceRoot validates and, when requested, removes one exact
// machine-owned directory tree. It never discovers roots, follows reparse
// points, adopts unknown descriptors, or deletes through a path-only check.
func PurgeWindowsNamespaceRoot(
	request WindowsNamespacePurgeRequest,
) (WindowsNamespacePurgeReport, error) {
	report := WindowsNamespacePurgeReport{
		SchemaVersion:    WindowsNamespacePurgeSchemaVersion,
		Root:             request.Root,
		ExpectedIdentity: request.ExpectedIdentity,
	}
	fail := func(err error) (WindowsNamespacePurgeReport, error) {
		report.Error = err.Error()
		return report, err
	}

	descriptors, err := validateWindowsNamespacePurgeRequest(request)
	if err != nil {
		return fail(err)
	}
	err = runWindowsManagedRuntimeSetupPrivilege(func() error {
		return purgeWindowsNamespaceRootPrivileged(request, descriptors, &report)
	})
	if err != nil {
		return fail(err)
	}
	report.OK = true
	return report, nil
}

func validateWindowsNamespacePurgeRequest(
	request WindowsNamespacePurgeRequest,
) (*windowsNamespacePurgeDescriptorSet, error) {
	if request.SchemaVersion != WindowsNamespacePurgeSchemaVersion {
		return nil, fmt.Errorf(
			"enterprise hooks: unsupported Windows namespace purge schema version %d",
			request.SchemaVersion,
		)
	}
	if err := validateWindowsNamespacePurgeRootPath(request.Root); err != nil {
		return nil, err
	}
	switch request.Mode {
	case "":
		if request.Operation != "" {
			return nil, fmt.Errorf("enterprise hooks: canonical namespace purge does not accept an operation")
		}
		if err := windowsNamespacePurgeRootScope(request.Profile, request.Root); err != nil {
			return nil, err
		}
	case WindowsNamespacePurgeModeUninstallStatePurge:
		if request.Operation != "" {
			return nil, fmt.Errorf("enterprise hooks: uninstall state purge does not accept an operation")
		}
		if err := windowsNamespacePurgeStateRootScope(request.Profile, request.Root); err != nil {
			return nil, err
		}
		if request.ExpectedIdentity == "" {
			return nil, fmt.Errorf("enterprise hooks: uninstall state purge requires the recorded root identity")
		}
	case WindowsNamespacePurgeModeUninstallInstallPurge:
		if request.Operation != WindowsNamespacePurgeOperationSealOnly &&
			request.Operation != WindowsNamespacePurgeOperationDelete {
			return nil, fmt.Errorf("enterprise hooks: uninstall install purge requires seal_only or delete operation")
		}
		if err := windowsNamespacePurgeInstallRootScope(request.Profile, request.Root); err != nil {
			return nil, err
		}
		if request.ExpectedIdentity == "" {
			return nil, fmt.Errorf("enterprise hooks: uninstall install purge requires the recorded root identity")
		}
	default:
		return nil, fmt.Errorf("enterprise hooks: unsupported Windows namespace purge mode")
	}
	if request.ExpectedIdentity != "" && !validWindowsManagedRuntimeIdentity(request.ExpectedIdentity) {
		return nil, fmt.Errorf("enterprise hooks: Windows namespace purge identity is invalid")
	}
	if _, err := parseWindowsNamespacePurgeGatewaySID(request.GatewayServiceSID); err != nil {
		return nil, err
	}
	descriptors, err := windowsNamespacePurgeCanonicalDescriptors(request.GatewayServiceSID)
	if err != nil {
		return nil, err
	}
	if request.Profile == winpath.EnterpriseProfileStandalone {
		if err := addWindowsNamespacePurgeInheritedDescriptors(descriptors, request.GatewayServiceSID); err != nil {
			return nil, err
		}
	}
	return descriptors, nil
}

// addWindowsNamespacePurgeInheritedDescriptors adds the inherited shapes of
// the standalone install root (InstallDirectory and ServiceInstallDirectory)
// to descriptors. Their owner is a placeholder: the match takes SYSTEM or
// Administrators (windowsNamespacePurgeInheritedMatches).
func addWindowsNamespacePurgeInheritedDescriptors(descriptors *windowsNamespacePurgeDescriptorSet, gatewaySID string) error {
	for _, extra := range []string{"", fmt.Sprintf("(A;OICIID;0x1200a9;;;%s)", gatewaySID)} {
		directory, err := windows.SecurityDescriptorFromString("O:SYG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)" + extra)
		if err != nil {
			return fmt.Errorf("enterprise hooks: build inherited namespace cleanup directory descriptor: %w", err)
		}
		file, err := windows.SecurityDescriptorFromString("O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)" + strings.Replace(extra, "OICIID", "ID", 1))
		if err != nil {
			return fmt.Errorf("enterprise hooks: build inherited namespace cleanup file descriptor: %w", err)
		}
		descriptors.inheritedDirectories = append(descriptors.inheritedDirectories, directory)
		descriptors.inheritedFiles = append(descriptors.inheritedFiles, file)
	}
	return nil
}

// windowsNamespacePurgeInheritedMatches reports whether the object behind
// handle is owned by SYSTEM or Administrators and has the control bits and
// exact DACL of one of allowed, whatever its primary group.
func windowsNamespacePurgeInheritedMatches(handle windows.Handle, allowed []*windows.SECURITY_DESCRIPTOR) (bool, error) {
	if len(allowed) == 0 {
		return false, nil
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, ownerDefaulted, err := actual.Owner()
	if err != nil || owner == nil || ownerDefaulted ||
		!(owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return false, err
	}
	actualControl, _, err := actual.Control()
	if err != nil {
		return false, err
	}
	actualDACL, actualDefaulted, err := actual.DACL()
	if err != nil || actualDACL == nil {
		return false, err
	}
	actualBytes, err := windowsNamespacePurgeACLBytes(actualDACL)
	if err != nil {
		return false, err
	}
	for _, candidate := range allowed {
		expectedControl, _, err := candidate.Control()
		if err != nil {
			return false, err
		}
		if actualControl&^windows.SE_DACL_AUTO_INHERITED != expectedControl&^windows.SE_DACL_AUTO_INHERITED {
			continue
		}
		expectedDACL, expectedDefaulted, err := candidate.DACL()
		if err != nil || expectedDACL == nil {
			return false, err
		}
		if actualDefaulted != expectedDefaulted {
			continue
		}
		expectedBytes, err := windowsNamespacePurgeACLBytes(expectedDACL)
		if err != nil {
			return false, err
		}
		equal := bytes.Equal(actualBytes, expectedBytes)
		runtime.KeepAlive(candidate)
		if equal {
			runtime.KeepAlive(actual)
			return true, nil
		}
	}
	runtime.KeepAlive(actual)
	return false, nil
}

func validateWindowsNamespacePurgeRootPath(path string) error {
	if path == "" || strings.TrimSpace(path) != path || strings.Contains(path, "/") {
		return fmt.Errorf("enterprise hooks: Windows namespace purge root is empty, padded, or noncanonical")
	}
	for _, character := range path {
		if character < 0x20 || character == 0x7f {
			return fmt.Errorf("enterprise hooks: Windows namespace purge root contains a control character")
		}
	}
	clean := filepath.Clean(path)
	if clean != path || !filepath.IsAbs(clean) || filepath.Dir(clean) == clean {
		return fmt.Errorf("enterprise hooks: Windows namespace purge root must be a canonical absolute child path")
	}
	leaf := filepath.Base(clean)
	if leaf == "" || leaf == "." || leaf == ".." || strings.TrimRight(leaf, " .") != leaf {
		return fmt.Errorf("enterprise hooks: Windows namespace purge root has an unsafe leaf")
	}
	if _, err := winpath.ValidateFixedNTFSMountedPath(clean); err != nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge root is not on fixed mounted NTFS: %w", err)
	}
	return nil
}

func validateWindowsNamespacePurgeProductionRoot(profile, path string) error {
	switch profile {
	case "":
		profile = winpath.EnterpriseProfileSecureClient
	case winpath.EnterpriseProfileSecureClient, winpath.EnterpriseProfileStandalone:
	default:
		return fmt.Errorf("enterprise hooks: namespace cleanup profile %q is not supported", profile)
	}
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve trusted Program Files for namespace cleanup: %w", err)
	}
	vendor := filepath.Join("Cisco", "Cisco Secure Client")
	if profile == winpath.EnterpriseProfileStandalone {
		vendor = "Cisco"
	}
	base := filepath.Join(programFiles, vendor)
	production := filepath.Join(base, "DefenseClaw")
	if strings.EqualFold(path, production) {
		return nil
	}
	certification := filepath.Join(base, "DefenseClaw-Cert")
	leaf := filepath.Base(path)
	if !strings.EqualFold(filepath.Dir(path), certification) ||
		len(leaf) != windowsNamespacePurgeCertRunIDLength ||
		leaf != strings.ToLower(leaf) {
		return fmt.Errorf("enterprise hooks: namespace cleanup root is outside the exact DefenseClaw install layouts")
	}
	for _, character := range leaf {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return fmt.Errorf("enterprise hooks: certification namespace cleanup root has an invalid run ID")
		}
	}
	return nil
}

func validateWindowsNamespacePurgeProductionStateRoot(profile, path string) error {
	programData, err := winpath.TrustedProgramData()
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve trusted ProgramData for namespace cleanup: %w", err)
	}
	// Scoped uninstall of a scoped install must be able to clean the scoped
	// state root the install created, so the certification layout is
	// accepted as it is for the install root.
	return validateWindowsNamespacePurgeLayoutRoot(profile, programData, path, "state root")
}

func validateWindowsNamespacePurgeProductionInstallRoot(profile, path string) error {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve trusted Program Files for namespace cleanup: %w", err)
	}
	// Native uninstall cleanup must be able to retire scoped unsigned-
	// certification install roots, or scoped tests cannot be uninstalled by
	// the EXE that installed them.
	return validateWindowsNamespacePurgeLayoutRoot(profile, programFiles, path, "install root")
}

// validateWindowsNamespacePurgeLayoutRoot accepts exactly the profile's
// production root <trusted>\<vendor>\DefenseClaw or a certification root
// <trusted>\<vendor>\DefenseClaw-Cert\<10 lowercase hex>.
func validateWindowsNamespacePurgeLayoutRoot(profile, trusted, path, label string) error {
	switch profile {
	case "":
		profile = winpath.EnterpriseProfileSecureClient
	case winpath.EnterpriseProfileSecureClient, winpath.EnterpriseProfileStandalone:
	default:
		return fmt.Errorf("enterprise hooks: namespace cleanup profile %q is not supported", profile)
	}
	vendor := filepath.Join("Cisco", "Cisco Secure Client")
	if profile == winpath.EnterpriseProfileStandalone {
		vendor = "Cisco"
	}
	base := filepath.Join(trusted, vendor)
	if strings.EqualFold(path, filepath.Join(base, "DefenseClaw")) {
		return nil
	}
	leaf := filepath.Base(path)
	if strings.EqualFold(filepath.Dir(path), filepath.Join(base, "DefenseClaw-Cert")) &&
		len(leaf) == windowsNamespacePurgeCertRunIDLength &&
		leaf == strings.ToLower(leaf) &&
		strings.Trim(leaf, "0123456789abcdef") == "" {
		return nil
	}
	return fmt.Errorf("enterprise hooks: namespace cleanup %s is outside the exact production DefenseClaw layout", label)
}

func parseWindowsNamespacePurgeGatewaySID(value string) (*windows.SID, error) {
	parts := strings.Split(value, "-")
	if len(parts) != 9 || parts[0] != "S" || parts[1] != "1" || parts[2] != "5" || parts[3] != "80" {
		return nil, fmt.Errorf("enterprise hooks: namespace cleanup gateway SID is not an exact NT SERVICE SID")
	}
	for _, part := range parts[4:] {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return nil, fmt.Errorf("enterprise hooks: namespace cleanup gateway SID is noncanonical")
		}
		parsed, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(parsed, 10) != part {
			return nil, fmt.Errorf("enterprise hooks: namespace cleanup gateway SID is noncanonical")
		}
	}
	sid, err := windows.StringToSid(value)
	if err != nil || sid == nil || sid.String() != value {
		return nil, fmt.Errorf("enterprise hooks: namespace cleanup gateway SID is invalid")
	}
	return sid, nil
}

func windowsNamespacePurgeCanonicalDescriptors(
	gatewaySID string,
) (*windowsNamespacePurgeDescriptorSet, error) {
	adminDirectory, err := windowsTargetsManifestCanonicalDescriptor(true)
	if err != nil {
		return nil, err
	}
	adminFile, err := windowsTargetsManifestCanonicalDescriptor(false)
	if err != nil {
		return nil, err
	}
	build := func(sddl, label string) (*windows.SECURITY_DESCRIPTOR, error) {
		descriptor, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return nil, fmt.Errorf("enterprise hooks: build canonical namespace cleanup %s descriptor: %w", label, err)
		}
		return descriptor, nil
	}
	installDirectory, err := build(
		"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
		"InstallDirectory",
	)
	if err != nil {
		return nil, err
	}
	serviceInstallDirectory, err := build(
		fmt.Sprintf(
			"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;%s)",
			gatewaySID,
		),
		"ServiceInstallDirectory",
	)
	if err != nil {
		return nil, err
	}
	installFile, err := build(
		"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)",
		"InstallFile",
	)
	if err != nil {
		return nil, err
	}
	serviceInstallFile, err := build(
		fmt.Sprintf(
			"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;%s)",
			gatewaySID,
		),
		"ServiceInstallFile",
	)
	if err != nil {
		return nil, err
	}
	// A LocalSystem writer (transaction recovery, the hook guardian's
	// restore) leaves an installed file owned by SYSTEM with the same
	// protected DACL. SYSTEM is as trusted an owner as Administrators, and
	// the forced uninstall refused such a hook binary as foreign
	// (GAP-1902); only the owner and group may differ.
	systemInstallFile, err := build(
		"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)",
		"SystemInstallFile",
	)
	if err != nil {
		return nil, err
	}
	systemServiceInstallFile, err := build(
		fmt.Sprintf(
			"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;%s)",
			gatewaySID,
		),
		"SystemServiceInstallFile",
	)
	if err != nil {
		return nil, err
	}
	return &windowsNamespacePurgeDescriptorSet{
		directories: []*windows.SECURITY_DESCRIPTOR{
			adminDirectory,
			installDirectory,
			serviceInstallDirectory,
		},
		files: []*windows.SECURITY_DESCRIPTOR{
			adminFile,
			installFile,
			serviceInstallFile,
			systemInstallFile,
			systemServiceInstallFile,
		},
		quarantine: adminDirectory,
		adminFile:  adminFile,
	}, nil
}

func windowsNamespacePurgeDescriptorsEqual(
	actual, expected *windows.SECURITY_DESCRIPTOR,
) (bool, error) {
	if actual == nil || expected == nil || !actual.IsValid() || !expected.IsValid() {
		return false, fmt.Errorf("security descriptor is unavailable or invalid")
	}
	actualControl, _, err := actual.Control()
	if err != nil {
		return false, err
	}
	expectedControl, _, err := expected.Control()
	if err != nil {
		return false, err
	}
	// NTFS may add the benign AutoInherited provenance bit when persisting an
	// otherwise identical protected descriptor. No owner, group, DACL, ACE, or
	// other control-bit difference is accepted.
	actualControl &^= windows.SE_DACL_AUTO_INHERITED
	expectedControl &^= windows.SE_DACL_AUTO_INHERITED
	if actualControl != expectedControl {
		return false, nil
	}
	actualOwner, actualOwnerDefaulted, err := actual.Owner()
	if err != nil {
		return false, err
	}
	expectedOwner, expectedOwnerDefaulted, err := expected.Owner()
	if err != nil {
		return false, err
	}
	if actualOwner == nil || expectedOwner == nil ||
		actualOwnerDefaulted != expectedOwnerDefaulted ||
		!actualOwner.Equals(expectedOwner) {
		return false, nil
	}
	actualGroup, actualGroupDefaulted, err := actual.Group()
	if err != nil {
		return false, err
	}
	expectedGroup, expectedGroupDefaulted, err := expected.Group()
	if err != nil {
		return false, err
	}
	if actualGroup == nil || expectedGroup == nil ||
		actualGroupDefaulted != expectedGroupDefaulted ||
		!actualGroup.Equals(expectedGroup) {
		return false, nil
	}
	actualDACL, actualDACLDefaulted, err := actual.DACL()
	if err != nil {
		return false, err
	}
	expectedDACL, expectedDACLDefaulted, err := expected.DACL()
	if err != nil {
		return false, err
	}
	if actualDACL == nil || expectedDACL == nil || actualDACLDefaulted != expectedDACLDefaulted {
		return false, nil
	}
	actualBytes, err := windowsNamespacePurgeACLBytes(actualDACL)
	if err != nil {
		return false, err
	}
	expectedBytes, err := windowsNamespacePurgeACLBytes(expectedDACL)
	if err != nil {
		return false, err
	}
	equal := bytes.Equal(actualBytes, expectedBytes)
	runtime.KeepAlive(actual)
	runtime.KeepAlive(expected)
	return equal, nil
}

func windowsNamespacePurgeACLBytes(acl *windows.ACL) ([]byte, error) {
	if acl == nil {
		return nil, fmt.Errorf("DACL is unavailable")
	}
	header := unsafe.Slice((*byte)(unsafe.Pointer(acl)), windowsNamespacePurgeACLHeaderSize)
	size := int(binary.LittleEndian.Uint16(header[2:4]))
	if size < windowsNamespacePurgeACLHeaderSize || size > windowsNamespacePurgeMaxDescriptorSize {
		return nil, fmt.Errorf("DACL length is invalid")
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(acl)), size), nil
}

func purgeWindowsNamespaceRootPrivileged(
	request WindowsNamespacePurgeRequest,
	descriptors *windowsNamespacePurgeDescriptorSet,
	report *WindowsNamespacePurgeReport,
) error {
	statePurge := request.Mode == WindowsNamespacePurgeModeUninstallStatePurge
	installPurge := request.Mode == WindowsNamespacePurgeModeUninstallInstallPurge
	allowACLDiff := statePurge || installPurge
	if request.ExpectedIdentity == "" {
		exists, err := windowsNamespacePurgeRootExists(request.Root)
		if err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("enterprise hooks: Windows namespace purge root appeared without an authenticated identity")
		}
		return nil
	}
	if statePurge || (installPurge && request.Operation == WindowsNamespacePurgeOperationDelete) {
		// The protected intent can survive deletion of an uninstall root
		// and even removal of its former vendor parent. An absent exact root requires
		// no directory trust or destructive handle to finish recovery. Lstat
		// reads the parent entry without requiring the root's drifted DACL;
		// errors other than absence are handled by the privileged open below.
		if _, err := os.Lstat(request.Root); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}

	parentPath := filepath.Dir(request.Root)
	if err := windowsNamespacePurgeAncestorTrust(parentPath); err != nil {
		return fmt.Errorf("enterprise hooks: reject namespace cleanup parent: %w", err)
	}
	parent, err := openWindowsNamespacePurgeParent(parentPath)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(parent)
	executableHandle, executableIdentity, err := windowsNamespacePurgeExecutable()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(executableHandle)

	rootAccess := uint32(windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES |
		windows.READ_CONTROL | windows.SYNCHRONIZE | windows.DELETE |
		windows.FILE_WRITE_ATTRIBUTES | windows.WRITE_DAC | windows.WRITE_OWNER)
	budget := &windowsNamespacePurgeBudget{entries: 1}
	rootHandle, err := openWindowsNamespacePurgeExclusive(
		budget,
		parent,
		filepath.Base(request.Root),
		request.Root,
		rootAccess,
		true,
		false,
	)
	if err != nil {
		if windowsNamespacePurgeChildMissing(err) {
			if statePurge || (installPurge && request.Operation == WindowsNamespacePurgeOperationDelete) {
				// A crash after deleting a root but before retiring the
				// protected purge intent must be safe to resume. The request
				// still carries the historical identity, so a replacement root
				// would fail the identity check below instead of being adopted.
				return nil
			}
			return fmt.Errorf("enterprise hooks: authenticated Windows namespace purge root is absent")
		}
		return fmt.Errorf("enterprise hooks: open Windows namespace purge root without following: %w", err)
	}
	rootIdentity, err := windowsManagedRuntimeHandleIdentity(rootHandle, true)
	if err != nil {
		_ = windows.CloseHandle(rootHandle)
		return fmt.Errorf("enterprise hooks: inspect Windows namespace purge root: %w", err)
	}
	if rootIdentity != request.ExpectedIdentity {
		_ = windows.CloseHandle(rootHandle)
		return fmt.Errorf("enterprise hooks: Windows namespace purge root identity changed")
	}

	root := &windowsNamespacePurgeNode{
		parent:    parent,
		name:      filepath.Base(request.Root),
		label:     request.Root,
		handle:    rootHandle,
		directory: true,
		identity:  rootIdentity,
	}
	defer root.close()
	socketPath := ""
	if installPurge {
		socketPath = filepath.Join(request.Root, "ipc", "defenseclaw_ipc.sock")
	}
	sealChildren := installPurge && request.Operation == WindowsNamespacePurgeOperationSealOnly
	if err := pinWindowsNamespacePurgeTree(root, 0, budget, descriptors, true, allowACLDiff, socketPath, sealChildren); err != nil {
		return err
	}
	if windowsNamespacePurgeTreeContainsIdentity(root, executableIdentity) {
		return fmt.Errorf("enterprise hooks: namespace cleanup refuses to remove its running executable identity")
	}
	if windowsNamespacePurgePostPin != nil {
		if err := windowsNamespacePurgePostPin(request.Root); err != nil {
			return fmt.Errorf("enterprise hooks: Windows namespace purge post-pin check: %w", err)
		}
	}
	if err := revalidateWindowsNamespacePurgeTree(root, descriptors, true, false, allowACLDiff); err != nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge tree changed after full preflight: %w", err)
	}
	if request.ValidateOnly {
		return nil
	}
	if installPurge && request.Operation == WindowsNamespacePurgeOperationSealOnly {
		if err := sealWindowsNamespacePurgeTree(root, descriptors, true); err != nil {
			return err
		}
		return revalidateWindowsNamespacePurgeTree(root, descriptors, true, false, false)
	}
	if err := applyWindowsNamespacePurgeQuarantine(root.handle, descriptors.quarantine); err != nil {
		return err
	}
	if err := revalidateWindowsNamespacePurgeTree(root, descriptors, true, true, allowACLDiff); err != nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge tree changed after quarantine: %w", err)
	}
	if windowsNamespacePurgePostValidation != nil {
		if err := windowsNamespacePurgePostValidation(root); err != nil {
			return fmt.Errorf("enterprise hooks: Windows namespace purge post-validation check: %w", err)
		}
	}
	if err := deleteWindowsNamespacePurgeNode(root, descriptors, true, allowACLDiff, report); err != nil {
		return err
	}
	report.Removed = true
	return nil
}

func windowsNamespacePurgeRootExists(path string) (bool, error) {
	pointer, err := winpath.UTF16Ptr(path)
	if err != nil {
		return false, err
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("enterprise hooks: inspect absent Windows namespace purge root: %w", err)
	}
	if closeErr := windows.CloseHandle(handle); closeErr != nil {
		return false, fmt.Errorf("enterprise hooks: close Windows namespace purge root probe: %w", closeErr)
	}
	return true, nil
}

func openWindowsNamespacePurgeParent(path string) (windows.Handle, error) {
	pointer, err := winpath.UTF16Ptr(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, fmt.Errorf("enterprise hooks: pin namespace cleanup parent without following: %w", err)
	}
	identity, identityErr := windowsManagedRuntimeHandleIdentity(handle, true)
	if identityErr != nil || identity == "" {
		_ = windows.CloseHandle(handle)
		if identityErr == nil {
			identityErr = fmt.Errorf("parent identity is unavailable")
		}
		return 0, fmt.Errorf("enterprise hooks: reject namespace cleanup parent handle: %w", identityErr)
	}
	return handle, nil
}

func openWindowsNamespacePurgeExecutable() (windows.Handle, string, error) {
	path, err := os.Executable()
	if err != nil {
		return 0, "", fmt.Errorf("enterprise hooks: resolve namespace cleanup executable: %w", err)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return 0, "", fmt.Errorf("enterprise hooks: resolve absolute namespace cleanup executable: %w", err)
	}
	if err := winpath.RejectReparseChain(path); err != nil {
		return 0, "", fmt.Errorf("enterprise hooks: namespace cleanup executable path is untrusted: %w", err)
	}
	pointer, err := winpath.UTF16Ptr(path)
	if err != nil {
		return 0, "", err
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, "", fmt.Errorf("enterprise hooks: pin namespace cleanup executable without following: %w", err)
	}
	identity, err := windowsNamespacePurgeHandleIdentity(handle, false, false)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return 0, "", fmt.Errorf("enterprise hooks: inspect namespace cleanup executable identity: %w", err)
	}
	return handle, identity, nil
}

func windowsNamespacePurgeTreeContainsIdentity(
	node *windowsNamespacePurgeNode,
	identity string,
) bool {
	if node == nil || identity == "" {
		return false
	}
	if !node.directory && node.identity == identity {
		return true
	}
	for _, child := range node.children {
		if windowsNamespacePurgeTreeContainsIdentity(child, identity) {
			return true
		}
	}
	return false
}

func openWindowsNamespacePurgeChild(
	parent windows.Handle,
	name string,
	access uint32,
	directoryOnly bool,
	share uint32,
) (windows.Handle, error) {
	return openWindowsNamespacePurgeChildWithSocket(parent, name, access, directoryOnly, share, false)
}

func openWindowsNamespacePurgeChildWithSocket(
	parent windows.Handle,
	name string,
	access uint32,
	directoryOnly bool,
	share uint32,
	allowUnixSocket bool,
) (windows.Handle, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\/\x00") {
		return 0, fmt.Errorf("enterprise hooks: invalid namespace cleanup child name")
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	objectFlags := uint32(windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE)
	if allowUnixSocket {
		// The AF_UNIX filesystem tag rejects OBJ_DONT_REPARSE even when
		// FILE_OPEN_REPARSE_POINT requests the leaf itself. The parent is a
		// pinned non-reparse directory handle; the leaf still opens without
		// following, and its exact tag is checked before any action. Some
		// Windows builds reject even this open for stale sockets; fail closed
		// rather than trying an unpinned path deletion.
		objectFlags = windows.OBJ_CASE_INSENSITIVE
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    objectName,
		Attributes:    objectFlags,
	}
	options := uint32(
		windows.FILE_OPEN_REPARSE_POINT |
			windows.FILE_OPEN_FOR_BACKUP_INTENT |
			windows.FILE_SYNCHRONOUS_IO_NONALERT,
	)
	if directoryOnly {
		options |= windows.FILE_DIRECTORY_FILE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(
		&handle,
		access,
		&attributes,
		&status,
		nil,
		0,
		share,
		windows.FILE_OPEN,
		options,
		0,
		0,
	)
	return handle, err
}

// openWindowsNamespacePurgeExclusive opens one entry of a purge with no
// sharing, as openWindowsNamespacePurgeChildWithSocket does. While another
// program holds the entry open (a sharing violation) it tries again until
// the purge's sharing deadline; the entries pinned so far stay pinned, so
// nothing can change under the purge in the meantime. An entry still held at
// the deadline refuses the purge with its full path.
func openWindowsNamespacePurgeExclusive(
	budget *windowsNamespacePurgeBudget,
	parent windows.Handle,
	name string,
	label string,
	access uint32,
	directoryOnly bool,
	allowUnixSocket bool,
) (windows.Handle, error) {
	for {
		handle, err := openWindowsNamespacePurgeChildWithSocket(parent, name, access, directoryOnly, 0, allowUnixSocket)
		if err == nil || !windowsNamespacePurgeSharingViolation(err) {
			return handle, err
		}
		now := time.Now()
		if budget.sharingDeadline.IsZero() {
			budget.sharingDeadline = now.Add(windowsNamespacePurgeSharingWait)
		}
		if !now.Before(budget.sharingDeadline) {
			// Name the holder when Windows can tell (GAP-2332): the error
			// said only "another program".
			holder := "another program"
			if names := windowsNamespacePurgeHolders(label); len(names) != 0 {
				holder = strings.Join(names, ", ")
			}
			return 0, fmt.Errorf(
				"%s is held open by %s (still open after waiting %s; close or end that program and run the same command again): %w",
				label, holder, windowsNamespacePurgeSharingWait, err,
			)
		}
		time.Sleep(windowsNamespacePurgeSharingPoll)
	}
}

// windowsNamespacePurgeHolders names the processes Restart Manager reports
// holding a path open; tests replace it.
var windowsNamespacePurgeHolders = processutil.FileHolders

func windowsNamespacePurgeSharingViolation(err error) bool {
	return errors.Is(err, windows.STATUS_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func windowsNamespacePurgeChildMissing(err error) bool {
	return errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) ||
		errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND) ||
		errors.Is(err, windows.STATUS_DELETE_PENDING) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func pinWindowsNamespacePurgeTree(
	node *windowsNamespacePurgeNode,
	depth int,
	budget *windowsNamespacePurgeBudget,
	descriptors *windowsNamespacePurgeDescriptorSet,
	root bool,
	allowACLDiff bool,
	socketPath string,
	sealChildren bool,
) error {
	if node == nil || node.handle == 0 || budget == nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge preflight state is unavailable")
	}
	if depth > windowsQuarantineMaxDepth {
		return fmt.Errorf(
			"enterprise hooks: Windows namespace purge exceeds maximum depth %d",
			windowsQuarantineMaxDepth,
		)
	}
	if err := validateWindowsNamespacePurgeNode(node, descriptors, root, false, allowACLDiff); err != nil {
		return err
	}
	if !node.directory {
		return nil
	}
	remaining := windowsQuarantineMaxEntries - budget.entries
	names, err := windowsNamespacePurgeDirectoryNames(node.handle, remaining)
	if err != nil {
		return fmt.Errorf("enterprise hooks: enumerate Windows namespace purge directory %s: %w", node.label, err)
	}
	node.names = make(map[string]struct{}, len(names))
	for _, name := range names {
		budget.entries++
		if budget.entries > windowsQuarantineMaxEntries {
			return fmt.Errorf(
				"enterprise hooks: Windows namespace purge exceeds maximum entry count %d",
				windowsQuarantineMaxEntries,
			)
		}
		node.names[name] = struct{}{}
		access := uint32(windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES |
			windows.READ_CONTROL | windows.SYNCHRONIZE | windows.DELETE |
			windows.FILE_WRITE_ATTRIBUTES)
		if sealChildren {
			access |= windows.WRITE_DAC | windows.WRITE_OWNER
		}
		label := filepath.Join(node.label, name)
		allowUnixSocket := socketPath != "" && strings.EqualFold(label, socketPath)
		handle, err := openWindowsNamespacePurgeExclusive(budget, node.handle, name, label, access, false, allowUnixSocket)
		if err != nil {
			return fmt.Errorf("enterprise hooks: pin Windows namespace purge child %q without following: %w", name, err)
		}
		directory, identity, err := inspectWindowsNamespacePurgeHandle(handle, allowUnixSocket)
		if err != nil {
			_ = windows.CloseHandle(handle)
			return fmt.Errorf("enterprise hooks: reject Windows namespace purge child %q: %w", name, err)
		}
		child := &windowsNamespacePurgeNode{
			parent:          node.handle,
			name:            name,
			label:           label,
			handle:          handle,
			directory:       directory,
			identity:        identity,
			allowUnixSocket: allowUnixSocket,
		}
		node.children = append(node.children, child)
		if err := pinWindowsNamespacePurgeTree(
			child,
			depth+1,
			budget,
			descriptors,
			false,
			allowACLDiff,
			socketPath,
			sealChildren,
		); err != nil {
			return err
		}
	}
	return nil
}

func inspectWindowsNamespacePurgeHandle(handle windows.Handle, allowUnixSocket bool) (bool, string, error) {
	var info windowsFileAttributeTagInfo
	err := windows.GetFileInformationByHandleEx(
		handle,
		windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		return false, "", err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		return false, "", fmt.Errorf("object is a reparse point or device")
	}
	directory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 &&
		(!allowUnixSocket || directory || info.ReparseTag != windowsNamespacePurgeAFUnixTag) {
		return false, "", fmt.Errorf("object has an unsafe reparse tag 0x%08x", info.ReparseTag)
	}
	identity, err := windowsNamespacePurgeHandleIdentityWithSocket(handle, directory, true, allowUnixSocket)
	if err != nil {
		return false, "", err
	}
	return directory, identity, nil
}

func windowsNamespacePurgeHandleIdentity(
	handle windows.Handle,
	directory bool,
	requireSingleLink bool,
) (string, error) {
	return windowsNamespacePurgeHandleIdentityWithSocket(handle, directory, requireSingleLink, false)
}

func windowsNamespacePurgeHandleIdentityWithSocket(
	handle windows.Handle,
	directory bool,
	requireSingleLink bool,
	allowUnixSocket bool,
) (string, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return "", err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DEVICE != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && !allowUnixSocket) ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return "", fmt.Errorf("object has an unsafe type")
	}
	if !directory && requireSingleLink && info.NumberOfLinks != 1 {
		return "", fmt.Errorf("file has %d hard links", info.NumberOfLinks)
	}
	return fmt.Sprintf(
		"%08x:%08x%08x",
		info.VolumeSerialNumber,
		info.FileIndexHigh,
		info.FileIndexLow,
	), nil
}

func validateWindowsNamespacePurgeNode(
	node *windowsNamespacePurgeNode,
	descriptors *windowsNamespacePurgeDescriptorSet,
	root bool,
	rootQuarantined bool,
	allowACLDiff bool,
) error {
	if node == nil || node.handle == 0 {
		return fmt.Errorf("enterprise hooks: Windows namespace purge handle is unavailable")
	}
	directory, identity, err := inspectWindowsNamespacePurgeHandle(node.handle, node.allowUnixSocket)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Windows namespace purge object %s: %w", node.label, err)
	}
	if directory != node.directory || identity != node.identity {
		return fmt.Errorf("enterprise hooks: Windows namespace purge object identity changed: %s", node.label)
	}
	if allowACLDiff && (!root || !rootQuarantined) {
		// The uninstall purges are authorized by a protected
		// identity-bound intent, not by each child's mutable DACL. Every
		// inode is still pinned exclusively, type-checked without following,
		// and checked for hard links before deletion.
		return nil
	}
	var allowed []*windows.SECURITY_DESCRIPTOR
	if root && rootQuarantined {
		allowed = []*windows.SECURITY_DESCRIPTOR{descriptors.quarantine}
	} else if node.directory {
		allowed = descriptors.directories
		if root {
			// A prior crash may leave this exact authenticated inode already
			// quarantined. Accept only the built-in canonical quarantine form.
			allowed = append(append([]*windows.SECURITY_DESCRIPTOR(nil), allowed...), descriptors.quarantine)
		}
	} else {
		allowed = descriptors.files
	}
	matched, err := windowsNamespacePurgeHandleMatches(node.handle, allowed)
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect Windows namespace purge descriptor for %s: %w", node.label, err)
	}
	if !matched && !root {
		// Below a root that matched its own canonical descriptor, an
		// object of a standalone purge may carry only the ACEs it inherited
		// from it: the shape a first install killed before it protected the
		// object leaves (p0-round:GAP-1365, GAP-1587). Only SYSTEM and
		// Administrators can write it, as for the canonical shapes.
		inherited := descriptors.inheritedFiles
		if node.directory {
			inherited = descriptors.inheritedDirectories
		}
		matched, err = windowsNamespacePurgeInheritedMatches(node.handle, inherited)
		if err != nil {
			return fmt.Errorf("enterprise hooks: inspect Windows namespace purge descriptor for %s: %w", node.label, err)
		}
	}
	if !matched {
		return fmt.Errorf("enterprise hooks: Windows namespace purge object has a foreign descriptor: %s", node.label)
	}
	return nil
}

func windowsNamespacePurgeHandleMatches(
	handle windows.Handle,
	allowed []*windows.SECURITY_DESCRIPTOR,
) (bool, error) {
	actual, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|
			windows.GROUP_SECURITY_INFORMATION|
			windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return false, err
	}
	if actual == nil {
		return false, fmt.Errorf("security descriptor is unavailable")
	}
	for _, candidate := range allowed {
		if candidate == nil {
			return false, fmt.Errorf("allowed security descriptor is unavailable")
		}
		equal, err := windowsNamespacePurgeDescriptorsEqual(actual, candidate)
		runtime.KeepAlive(candidate)
		if err != nil {
			return false, err
		}
		if equal {
			return true, nil
		}
	}
	return false, nil
}

func revalidateWindowsNamespacePurgeTree(
	node *windowsNamespacePurgeNode,
	descriptors *windowsNamespacePurgeDescriptorSet,
	root bool,
	rootQuarantined bool,
	allowACLDiff bool,
) error {
	if err := validateWindowsNamespacePurgeNode(node, descriptors, root, rootQuarantined, allowACLDiff); err != nil {
		return err
	}
	if node.directory {
		if err := requireWindowsNamespacePurgeNames(node.handle, node.names, node.label); err != nil {
			return err
		}
	}
	for _, child := range node.children {
		if err := revalidateWindowsNamespacePurgeTree(child, descriptors, false, false, allowACLDiff); err != nil {
			return err
		}
	}
	return nil
}

func requireWindowsNamespacePurgeNames(
	handle windows.Handle,
	expected map[string]struct{},
	label string,
) error {
	names, err := windowsNamespacePurgeDirectoryNames(handle, len(expected))
	if err != nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge names changed for %s: %w", label, err)
	}
	if len(names) != len(expected) {
		return fmt.Errorf("enterprise hooks: Windows namespace purge names changed for %s", label)
	}
	for _, name := range names {
		if _, ok := expected[name]; !ok {
			return fmt.Errorf("enterprise hooks: Windows namespace purge directory %s gained entry %q", label, name)
		}
	}
	return nil
}

func windowsNamespacePurgeDirectoryNames(handle windows.Handle, maximum int) ([]string, error) {
	if maximum < 0 || maximum > windowsQuarantineMaxEntries {
		return nil, fmt.Errorf("directory enumeration bound is invalid")
	}
	aligned := make([]uint64, windowsQuarantineDirectoryBufferSize/8)
	buffer := unsafe.Slice((*byte)(unsafe.Pointer(&aligned[0])), windowsQuarantineDirectoryBufferSize)
	names := make([]string, 0, min(maximum, 16))
	infoClass := uint32(windows.FileFullDirectoryRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(
			handle,
			infoClass,
			&buffer[0],
			uint32(len(buffer)),
		)
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		for offset := 0; ; {
			if offset < 0 || offset+windowsFullDirectoryInfoNameOffset > len(buffer) {
				return nil, fmt.Errorf("invalid directory record")
			}
			next := *(*uint32)(unsafe.Pointer(&buffer[offset]))
			nameBytes := *(*uint32)(unsafe.Pointer(&buffer[offset+60]))
			if nameBytes%2 != 0 ||
				uint64(offset)+windowsFullDirectoryInfoNameOffset+uint64(nameBytes) > uint64(len(buffer)) {
				return nil, fmt.Errorf("invalid directory name length")
			}
			nameUnits := unsafe.Slice(
				(*uint16)(unsafe.Pointer(&buffer[offset+windowsFullDirectoryInfoNameOffset])),
				int(nameBytes/2),
			)
			name := windows.UTF16ToString(nameUnits)
			if name != "." && name != ".." {
				if name == "" || strings.ContainsAny(name, "\\/\x00") {
					return nil, fmt.Errorf("invalid directory child name")
				}
				if len(names) >= maximum {
					return nil, fmt.Errorf("directory exceeds bounded entry count %d", maximum)
				}
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			if next < windowsFullDirectoryInfoNameOffset ||
				uint64(offset)+uint64(next) >= uint64(len(buffer)) {
				return nil, fmt.Errorf("invalid directory continuation")
			}
			offset += int(next)
		}
		infoClass = uint32(windows.FileFullDirectoryInfo)
	}
}

func applyWindowsNamespacePurgeQuarantine(
	handle windows.Handle,
	descriptor *windows.SECURITY_DESCRIPTOR,
) error {
	if descriptor == nil {
		return fmt.Errorf("enterprise hooks: Windows namespace quarantine descriptor is unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve Windows namespace quarantine owner: %w", err)
	}
	if owner == nil {
		return fmt.Errorf("enterprise hooks: Windows namespace quarantine owner is unavailable")
	}
	group, _, err := descriptor.Group()
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve Windows namespace quarantine group: %w", err)
	}
	if group == nil {
		return fmt.Errorf("enterprise hooks: Windows namespace quarantine group is unavailable")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("enterprise hooks: resolve Windows namespace quarantine DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("enterprise hooks: Windows namespace quarantine DACL is unavailable")
	}
	securityInformation := windows.SECURITY_INFORMATION(
		windows.OWNER_SECURITY_INFORMATION |
			windows.GROUP_SECURITY_INFORMATION |
			windows.DACL_SECURITY_INFORMATION |
			windows.PROTECTED_DACL_SECURITY_INFORMATION,
	)
	err = windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		securityInformation,
		owner,
		group,
		dacl,
		nil,
	)
	runtime.KeepAlive(descriptor)
	if err != nil {
		return fmt.Errorf("enterprise hooks: quarantine Windows namespace root by handle: %w", err)
	}
	return nil
}

// sealWindowsNamespacePurgeTree makes the identity-bound InstallRoot readable
// by the elevated finalizer before its later deletion. Every name and inode
// remains pinned by an exclusive no-follow handle throughout the operation.
func sealWindowsNamespacePurgeTree(
	node *windowsNamespacePurgeNode,
	descriptors *windowsNamespacePurgeDescriptorSet,
	root bool,
) error {
	if err := validateWindowsNamespacePurgeNode(node, descriptors, root, false, true); err != nil {
		return err
	}
	if node.directory {
		if err := requireWindowsNamespacePurgeNames(node.handle, node.names, node.label); err != nil {
			return err
		}
	}
	for _, child := range node.children {
		if err := sealWindowsNamespacePurgeTree(child, descriptors, false); err != nil {
			return err
		}
	}
	desired := descriptors.adminFile
	if node.directory {
		desired = descriptors.quarantine
	}
	if err := applyWindowsNamespacePurgeQuarantine(node.handle, desired); err != nil {
		return fmt.Errorf("enterprise hooks: seal Windows namespace object %s: %w", node.label, err)
	}
	matched, err := windowsNamespacePurgeHandleMatches(node.handle, []*windows.SECURITY_DESCRIPTOR{desired})
	if err != nil {
		return fmt.Errorf("enterprise hooks: verify sealed Windows namespace object %s: %w", node.label, err)
	}
	if !matched {
		return fmt.Errorf("enterprise hooks: Windows namespace object did not accept canonical seal: %s", node.label)
	}
	return nil
}

func deleteWindowsNamespacePurgeNode(
	node *windowsNamespacePurgeNode,
	descriptors *windowsNamespacePurgeDescriptorSet,
	root bool,
	allowACLDiff bool,
	report *WindowsNamespacePurgeReport,
) error {
	if err := validateWindowsNamespacePurgeNode(node, descriptors, root, root, allowACLDiff); err != nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge object changed before deletion: %w", err)
	}
	if node.directory {
		if err := requireWindowsNamespacePurgeNames(node.handle, node.names, node.label); err != nil {
			return err
		}
	}
	for _, child := range node.children {
		if err := deleteWindowsNamespacePurgeNode(child, descriptors, false, allowACLDiff, report); err != nil {
			return err
		}
	}
	if node.directory {
		names, err := windowsNamespacePurgeDirectoryNames(node.handle, 0)
		if err != nil {
			return fmt.Errorf("enterprise hooks: Windows namespace purge directory is not empty after child removal: %s: %w", node.label, err)
		}
		if len(names) != 0 {
			return fmt.Errorf("enterprise hooks: Windows namespace purge directory is not empty after child removal: %s", node.label)
		}
	}
	attributes, err := windowsQuarantineHandleAttributes(node.handle)
	if err != nil {
		return err
	}
	if !node.directory {
		identity, err := windowsNamespacePurgeHandleIdentityWithSocket(node.handle, false, true, node.allowUnixSocket)
		if err != nil || identity != node.identity {
			if err == nil {
				err = fmt.Errorf("file identity changed")
			}
			return fmt.Errorf(
				"enterprise hooks: Windows namespace purge file changed immediately before disposition %s: %w",
				node.label,
				err,
			)
		}
	}
	if err := markWindowsQuarantineHandleForDeletion(node.handle, attributes); err != nil {
		return fmt.Errorf("enterprise hooks: mark Windows namespace purge object for deletion %s: %w", node.label, err)
	}
	if err := windows.CloseHandle(node.handle); err != nil {
		return fmt.Errorf("enterprise hooks: close deleted Windows namespace purge object %s: %w", node.label, err)
	}
	node.handle = 0
	if err := requireWindowsNamespacePurgeChildAbsent(node.parent, node.name); err != nil {
		return fmt.Errorf("enterprise hooks: Windows namespace purge binding remains for %s: %w", node.label, err)
	}
	report.EntriesRemoved++
	return nil
}

func requireWindowsNamespacePurgeChildAbsent(parent windows.Handle, name string) error {
	handle, err := openWindowsNamespacePurgeChild(
		parent,
		name,
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		false,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
	)
	if windowsNamespacePurgeChildMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = windows.CloseHandle(handle)
	return windows.ERROR_ALREADY_EXISTS
}
