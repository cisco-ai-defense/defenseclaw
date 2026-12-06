//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
)

const windowsNamespacePurgeTestGatewaySID = "S-1-5-80-123456789-234567890-345678901-456789012-567890123"

func TestValidateWindowsNamespacePurgeProductionRootAcceptsOnlyExactLayouts(t *testing.T) {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		t.Fatalf("resolve trusted Program Files: %v", err)
	}
	base := filepath.Join(programFiles, "Cisco", "Cisco Secure Client")
	production := filepath.Join(base, "DefenseClaw")
	certification := filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4e")
	for name, path := range map[string]string{
		"production":    production,
		"certification": certification,
	} {
		t.Run("accept_"+name, func(t *testing.T) {
			if err := validateWindowsNamespacePurgeProductionRoot("", path); err != nil {
				t.Fatalf("validate trusted namespace root %s: %v", path, err)
			}
		})
	}

	for name, path := range map[string]string{
		"sibling":              filepath.Join(base, "DefenseClaw-Other"),
		"production parent":    base,
		"certification parent": filepath.Join(base, "DefenseClaw-Cert"),
		"uppercase run ID":     filepath.Join(base, "DefenseClaw-Cert", "0A1B2C3D4E"),
		"short run ID":         filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4"),
		"long run ID":          filepath.Join(base, "DefenseClaw-Cert", "00a1b2c3d4e"),
		"nonhex run ID":        filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4g"),
		"arbitrary root":       filepath.Join(programFiles, "Unrelated", "DefenseClaw"),
	} {
		t.Run("reject_"+name, func(t *testing.T) {
			if err := validateWindowsNamespacePurgeProductionRoot("", path); err == nil {
				t.Fatalf("untrusted namespace root was accepted: %s", path)
			}
		})
	}
}

func TestValidateWindowsNamespacePurgeProductionRootIsProfileScoped(t *testing.T) {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		t.Fatalf("resolve trusted Program Files: %v", err)
	}
	secureClient := filepath.Join(programFiles, "Cisco", "Cisco Secure Client", "DefenseClaw")
	standalone := filepath.Join(programFiles, "Cisco", "DefenseClaw")
	standaloneCert := filepath.Join(programFiles, "Cisco", "DefenseClaw-Cert", "0a1b2c3d4e")
	for _, tc := range []struct {
		profile string
		path    string
		accept  bool
	}{
		{"", secureClient, true},
		{"secure_client", secureClient, true},
		{"", standalone, false},
		{"secure_client", standaloneCert, false},
		{"standalone", standalone, true},
		{"standalone", standaloneCert, true},
		{"standalone", secureClient, false},
		{"Standalone", standalone, false},
		{"other", standalone, false},
	} {
		err := validateWindowsNamespacePurgeProductionRoot(tc.profile, tc.path)
		if tc.accept && err != nil {
			t.Fatalf("profile %q root %s: %v", tc.profile, tc.path, err)
		}
		if !tc.accept && err == nil {
			t.Fatalf("profile %q accepted foreign root %s", tc.profile, tc.path)
		}
	}
}

func TestValidateWindowsNamespacePurgeProductionStateRootAcceptsOnlyExactLayout(t *testing.T) {
	programData, err := winpath.TrustedProgramData()
	if err != nil {
		t.Fatalf("resolve trusted ProgramData: %v", err)
	}
	base := filepath.Join(programData, "Cisco", "Cisco Secure Client")
	production := filepath.Join(base, "DefenseClaw")
	// Both the signed production StateRoot and the scoped certification
	// StateRoot (DefenseClaw-Cert\<10-hex-char runID>) are valid managed-
	// enterprise roots. The validator must accept both.
	for name, path := range map[string]string{
		"production":    production,
		"certification": filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4e"),
	} {
		t.Run("accept/"+name, func(t *testing.T) {
			if err := validateWindowsNamespacePurgeProductionStateRoot("", path); err != nil {
				t.Fatalf("validate %s StateRoot: %v", name, err)
			}
		})
	}
	for name, path := range map[string]string{
		"vendor parent":           base,
		"sibling":                 filepath.Join(base, "AVC"),
		"descendant":              filepath.Join(production, "install"),
		"certification parent":    filepath.Join(base, "DefenseClaw-Cert"),
		"certification short id":  filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d"),
		"certification long id":   filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4e5f"),
		"certification bad chars": filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3dXZ"),
	} {
		t.Run("reject/"+name, func(t *testing.T) {
			if err := validateWindowsNamespacePurgeProductionStateRoot("", path); err == nil {
				t.Fatalf("non-production StateRoot was accepted: %s", path)
			}
		})
	}
}

func TestValidateWindowsNamespacePurgeProductionInstallRootAcceptsOnlyExactLayout(t *testing.T) {
	programFiles, err := winpath.TrustedProgramFiles()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(programFiles, "Cisco", "Cisco Secure Client")
	production := filepath.Join(base, "DefenseClaw")
	// Both the signed production InstallRoot and the scoped certification
	// InstallRoot are valid managed-enterprise roots. The validator must
	// accept both.
	for name, path := range map[string]string{
		"production":    production,
		"certification": filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4e"),
	} {
		t.Run("accept/"+name, func(t *testing.T) {
			if err := validateWindowsNamespacePurgeProductionInstallRoot("", path); err != nil {
				t.Fatalf("validate %s InstallRoot: %v", name, err)
			}
		})
	}
	for name, path := range map[string]string{
		"vendor parent":           base,
		"sibling":                 filepath.Join(base, "AVC"),
		"descendant":              filepath.Join(production, "bin"),
		"certification parent":    filepath.Join(base, "DefenseClaw-Cert"),
		"certification short id":  filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d"),
		"certification long id":   filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3d4e5f"),
		"certification bad chars": filepath.Join(base, "DefenseClaw-Cert", "0a1b2c3dXZ"),
	} {
		t.Run("reject/"+name, func(t *testing.T) {
			if err := validateWindowsNamespacePurgeProductionInstallRoot("", path); err == nil {
				t.Fatalf("non-production InstallRoot was accepted: %s", path)
			}
		})
	}
}

func TestValidateWindowsNamespacePurgeRequestRequiresInstallOperationAndIdentity(t *testing.T) {
	oldScope := windowsNamespacePurgeInstallRootScope
	windowsNamespacePurgeInstallRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeInstallRootScope = oldScope })
	request := WindowsNamespacePurgeRequest{
		SchemaVersion:     WindowsNamespacePurgeSchemaVersion,
		Mode:              WindowsNamespacePurgeModeUninstallInstallPurge,
		Operation:         WindowsNamespacePurgeOperationSealOnly,
		Root:              filepath.Join(t.TempDir(), "managed-root"),
		ExpectedIdentity:  "00000001:0000000000000001",
		GatewayServiceSID: windowsNamespacePurgeTestGatewaySID,
	}
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err != nil || descriptors == nil {
		t.Fatalf("validate install seal request: descriptors=%v error=%v", descriptors, err)
	}
	request.Operation = WindowsNamespacePurgeOperationDelete
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err != nil || descriptors == nil {
		t.Fatalf("validate install delete request: descriptors=%v error=%v", descriptors, err)
	}
	request.ExpectedIdentity = ""
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err == nil || descriptors != nil {
		t.Fatalf("install purge without identity was accepted: descriptors=%v", descriptors)
	}
	request.ExpectedIdentity = "00000001:0000000000000001"
	for _, operation := range []string{"", "unknown"} {
		request.Operation = operation
		if descriptors, err := validateWindowsNamespacePurgeRequest(request); err == nil || descriptors != nil {
			t.Fatalf("install purge accepted operation %q: descriptors=%v", operation, descriptors)
		}
	}
	request.Mode = ""
	request.Operation = WindowsNamespacePurgeOperationDelete
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err == nil || descriptors != nil {
		t.Fatalf("canonical mode accepted install operation: descriptors=%v", descriptors)
	}
}

func TestValidateWindowsNamespacePurgeRequestRequiresStatePurgeIdentity(t *testing.T) {
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })

	request := WindowsNamespacePurgeRequest{
		SchemaVersion:     WindowsNamespacePurgeSchemaVersion,
		Mode:              WindowsNamespacePurgeModeUninstallStatePurge,
		Root:              filepath.Join(t.TempDir(), "managed-root"),
		ExpectedIdentity:  "00000001:0000000000000001",
		GatewayServiceSID: windowsNamespacePurgeTestGatewaySID,
	}
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err != nil || descriptors == nil {
		t.Fatalf("validate state purge request: descriptors=%v error=%v", descriptors, err)
	}
	request.ExpectedIdentity = ""
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err == nil || descriptors != nil {
		t.Fatalf("state purge without a recorded identity was accepted: descriptors=%v", descriptors)
	}
	request.Mode = "unknown"
	request.ExpectedIdentity = "00000001:0000000000000001"
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err == nil || descriptors != nil {
		t.Fatalf("unknown namespace purge mode was accepted: descriptors=%v", descriptors)
	}
}

func TestValidateWindowsNamespacePurgeRequestRejectsInvalidGatewayServiceSID(t *testing.T) {
	oldRootScope := windowsNamespacePurgeRootScope
	windowsNamespacePurgeRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeRootScope = oldRootScope })

	request := WindowsNamespacePurgeRequest{
		SchemaVersion:     WindowsNamespacePurgeSchemaVersion,
		Root:              filepath.Join(t.TempDir(), "managed-root"),
		GatewayServiceSID: windowsNamespacePurgeTestGatewaySID,
	}
	if descriptors, err := validateWindowsNamespacePurgeRequest(request); err != nil || descriptors == nil {
		t.Fatalf("validate canonical namespace purge request: descriptors=%v error=%v", descriptors, err)
	}

	for name, sid := range map[string]string{
		"empty":               "",
		"local system":        "S-1-5-18",
		"builtin admins":      "S-1-5-32-544",
		"user SID":            "S-1-5-21-1-2-3-1001",
		"lowercase prefix":    "s-1-5-80-1-2-3-4-5",
		"too few components":  "S-1-5-80-1-2-3-4",
		"too many components": "S-1-5-80-1-2-3-4-5-6",
		"leading zero":        "S-1-5-80-01-2-3-4-5",
		"overflow":            "S-1-5-80-4294967296-2-3-4-5",
		"nonnumeric":          "S-1-5-80-one-2-3-4-5",
	} {
		t.Run(name, func(t *testing.T) {
			invalid := request
			invalid.GatewayServiceSID = sid
			if descriptors, err := validateWindowsNamespacePurgeRequest(invalid); err == nil || descriptors != nil {
				t.Fatalf("invalid gateway SID accepted: %q descriptors=%v", sid, descriptors)
			}
		})
	}
}

func TestPurgeWindowsNamespaceRootValidatesThenRemovesPinnedTree(t *testing.T) {
	request, root := newWindowsNamespacePurgeTestTree(t)
	request.ValidateOnly = true
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil {
		t.Fatalf("validate namespace purge tree: %v", err)
	}
	if !report.OK || report.Removed || report.EntriesRemoved != 0 || report.Error != "" {
		t.Fatalf("validate-only report = %#v", report)
	}
	if _, err := os.Stat(filepath.Join(root, "nested", "payload.bin")); err != nil {
		t.Fatalf("validate-only mutated tree: %v", err)
	}

	request.ValidateOnly = false
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil {
		t.Fatalf("purge namespace tree: %v", err)
	}
	if !report.OK || !report.Removed || report.EntriesRemoved != 3 || report.Error != "" {
		t.Fatalf("purge report = %#v", report)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("purged root remains: %v", err)
	}
}

func TestPurgeWindowsNamespaceRootExclusivePinRejectsSharedReadHandle(t *testing.T) {
	request, root := newWindowsNamespacePurgeTestTree(t)
	shortenWindowsNamespacePurgeSharingWait(t, 200*time.Millisecond)
	previousHolders := windowsNamespacePurgeHolders
	t.Cleanup(func() { windowsNamespacePurgeHolders = previousHolders })
	windowsNamespacePurgeHolders = func(string) []string { return nil }
	payload := filepath.Join(root, "nested", "payload.bin")
	handle, err := openWindowsTargetsManifestObject(payload, false, windows.GENERIC_READ)
	if err != nil {
		t.Fatalf("open ordinary shared read handle: %v", err)
	}
	t.Cleanup(func() {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	})

	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		(!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.STATUS_SHARING_VIOLATION)) {
		t.Fatalf("shared-read purge report=%#v error=%v", report, err)
	}
	// GAP-0848: the refusal names the file and what to do, not only its name.
	if !strings.Contains(err.Error(), payload+" is held open by another program") {
		t.Fatalf("shared-read purge error does not name the held file: %v", err)
	}
	if got, readErr := os.ReadFile(payload); readErr != nil || string(got) != "payload" {
		t.Fatalf("failed exclusive preflight mutated payload: %q, %v", got, readErr)
	}
	if err := validateWindowsTargetsManifestObject(root, true); err != nil {
		t.Fatalf("failed exclusive preflight mutated root descriptor: %v", err)
	}

	if err := windows.CloseHandle(handle); err != nil {
		t.Fatalf("close ordinary shared read handle: %v", err)
	}
	handle = 0
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || !report.Removed || report.EntriesRemoved != 3 {
		t.Fatalf("purge after closing shared reader report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceRootValidateOnlyRequiresExclusivePinsWithoutMutation(t *testing.T) {
	request, root := newWindowsNamespacePurgeTestTree(t)
	shortenWindowsNamespacePurgeSharingWait(t, 200*time.Millisecond)
	payload := filepath.Join(root, "nested", "payload.bin")
	handle, err := openWindowsTargetsManifestObject(payload, false, windows.GENERIC_READ)
	if err != nil {
		t.Fatalf("open ordinary shared read handle: %v", err)
	}
	t.Cleanup(func() {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	})

	request.ValidateOnly = true
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		(!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.STATUS_SHARING_VIOLATION)) {
		t.Fatalf("shared-read validate-only report=%#v error=%v", report, err)
	}
	for path, directory := range map[string]bool{
		root:                          true,
		filepath.Join(root, "nested"): true,
		payload:                       false,
	} {
		if err := validateWindowsTargetsManifestObject(path, directory); err != nil {
			t.Fatalf("validate-only failure mutated %s: %v", path, err)
		}
	}
	if got, readErr := os.ReadFile(payload); readErr != nil || string(got) != "payload" {
		t.Fatalf("validate-only failure mutated payload: %q, %v", got, readErr)
	}

	if err := windows.CloseHandle(handle); err != nil {
		t.Fatalf("close ordinary shared read handle: %v", err)
	}
	handle = 0
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("validate-only after closing shared reader report=%#v error=%v", report, err)
	}
	if _, err := os.Stat(payload); err != nil {
		t.Fatalf("successful validate-only removed payload: %v", err)
	}
}

// GAP-0848: the printed FORCE uninstall failed on native Windows with every
// DefenseClaw service stopped, because another program had
// defenseclaw-hook.exe open for a moment (a hash check, a scanner) when the
// purge pinned it with no sharing. A reader that closes the file, its folder
// or the root itself within the purge's wait no longer refuses it: the purge
// waits, still with no sharing, and then validates and removes the whole
// tree. Before, the first sharing violation refused the purge at once.
func TestPurgeWindowsNamespaceRootWaitsForAReaderThatCloses(t *testing.T) {
	for _, held := range []struct {
		name      string
		directory bool
		path      func(root string) string
	}{
		{name: "file", path: func(root string) string { return filepath.Join(root, "nested", "payload.bin") }},
		{name: "folder", directory: true, path: func(root string) string { return filepath.Join(root, "nested") }},
		{name: "root", directory: true, path: func(root string) string { return root }},
	} {
		for _, validateOnly := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/validate-only=%t", held.name, validateOnly), func(t *testing.T) {
				request, root := newWindowsNamespacePurgeTestTree(t)
				shortenWindowsNamespacePurgeSharingWait(t, 20*time.Second)
				handle := openWindowsNamespacePurgeTestReader(t, held.path(root), held.directory)
				const holdFor = 400 * time.Millisecond
				released := make(chan error, 1)
				go func() {
					time.Sleep(holdFor)
					released <- windows.CloseHandle(handle)
				}()
				request.ValidateOnly = validateOnly
				started := time.Now()
				report, err := PurgeWindowsNamespaceRoot(request)
				elapsed := time.Since(started)
				if closeErr := <-released; closeErr != nil {
					t.Fatalf("close the reader: %v", closeErr)
				}
				if err != nil || !report.OK || report.Error != "" {
					t.Fatalf("purge with a reader that closes report=%#v error=%v", report, err)
				}
				if elapsed < holdFor/2 {
					t.Fatalf("the purge finished in %s while the reader held %s for %s", elapsed, held.path(root), holdFor)
				}
				_, statErr := os.Lstat(root)
				if validateOnly {
					if report.Removed || statErr != nil {
						t.Fatalf("validate-only removed the tree: report=%#v stat=%v", report, statErr)
					}
					return
				}
				if !report.Removed || report.EntriesRemoved != 3 || !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("purge report=%#v, root stat %v: want the whole tree removed", report, statErr)
				}
			})
		}
	}
}

func shortenWindowsNamespacePurgeSharingWait(t *testing.T, wait time.Duration) {
	t.Helper()
	previous, previousPoll := windowsNamespacePurgeSharingWait, windowsNamespacePurgeSharingPoll
	windowsNamespacePurgeSharingWait, windowsNamespacePurgeSharingPoll = wait, 20*time.Millisecond
	t.Cleanup(func() {
		windowsNamespacePurgeSharingWait, windowsNamespacePurgeSharingPoll = previous, previousPoll
	})
}

// openWindowsNamespacePurgeTestReader opens path for reading as an ordinary
// program does: Get-FileHash shares only reading, so neither a delete nor an
// exclusive open can share with it.
func openWindowsNamespacePurgeTestReader(t *testing.T, path string, directory bool) windows.Handle {
	t.Helper()
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	flags := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if directory {
		flags = windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		t.Fatalf("open a reader of %s: %v", path, err)
	}
	return handle
}

func TestPurgeWindowsNamespaceRootRejectsRunningExecutableIdentity(t *testing.T) {
	request, root := newWindowsNamespacePurgeTestTree(t)
	payload := filepath.Join(root, "nested", "payload.bin")
	handle, err := openWindowsTargetsManifestObject(payload, false, 0)
	if err != nil {
		t.Fatalf("pin in-tree executable identity fixture: %v", err)
	}
	identity, err := windowsNamespacePurgeHandleIdentity(handle, false, true)
	if err != nil {
		_ = windows.CloseHandle(handle)
		t.Fatalf("inspect in-tree executable identity fixture: %v", err)
	}

	oldExecutable := windowsNamespacePurgeExecutable
	windowsNamespacePurgeExecutable = func() (windows.Handle, string, error) {
		returned := handle
		handle = 0
		return returned, identity, nil
	}
	t.Cleanup(func() {
		windowsNamespacePurgeExecutable = oldExecutable
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	})

	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		!strings.Contains(err.Error(), "running executable identity") {
		t.Fatalf("in-tree executable purge report=%#v error=%v", report, err)
	}
	if got, readErr := os.ReadFile(payload); readErr != nil || string(got) != "payload" {
		t.Fatalf("in-tree executable rejection mutated payload: %q, %v", got, readErr)
	}
}

func TestPurgeWindowsNamespaceRootRejectsHardLinkedFile(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	outside := filepath.Join(filepath.Dir(root), "outside.bin")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsTargetsManifestObject(outside, false); err != nil {
		t.Fatalf("protect outside file: %v", err)
	}
	linked := filepath.Join(root, "linked.bin")
	if err := os.Link(outside, linked); err != nil {
		t.Fatalf("create hard-link fixture: %v", err)
	}

	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		!strings.Contains(strings.ToLower(err.Error()), "hard link") {
		t.Fatalf("hard-link purge report=%#v error=%v", report, err)
	}
	if got, readErr := os.ReadFile(outside); readErr != nil || string(got) != "outside" {
		t.Fatalf("outside hard-link peer changed: %q, %v", got, readErr)
	}
	if _, statErr := os.Stat(root); statErr != nil {
		t.Fatalf("rejected root was removed: %v", statErr)
	}
}

func TestPurgeWindowsNamespaceRootRejectsSymbolicLinkChild(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	outside := filepath.Join(filepath.Dir(root), "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "redirect")
	testenv.Symlink(t, outside, link)

	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("reparse purge report=%#v error=%v", report, err)
	}
	if got, readErr := os.ReadFile(sentinel); readErr != nil || string(got) != "preserve" {
		t.Fatalf("symbolic-link target changed: %q, %v", got, readErr)
	}
}

func TestPurgeWindowsNamespaceRootRejectsJunctionChild(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	outside := filepath.Join(filepath.Dir(root), "outside-junction-target")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(root, "junction")
	output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", junction, outside).CombinedOutput()
	if err != nil {
		t.Skipf("Windows junction fixtures are unavailable: %v (%s)", err, output)
	}

	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("junction purge report=%#v error=%v", report, err)
	}
	if got, readErr := os.ReadFile(sentinel); readErr != nil || string(got) != "preserve" {
		t.Fatalf("junction target changed: %q, %v", got, readErr)
	}
}

// GAP-1902: an installed file a LocalSystem writer restored (owner and group
// SYSTEM, the protected install DACL) is DefenseClaw's own; the forced
// uninstall's exact-root purge accepts it. Any other owner, or another DACL,
// stays foreign.
func TestWindowsNamespacePurgeAcceptsSystemOwnedInstallFile(t *testing.T) {
	descriptors, err := windowsNamespacePurgeCanonicalDescriptors(windowsNamespacePurgeTestGatewaySID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sddl string
		want bool
	}{
		{"O:SYG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", true},
		{"O:SYG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;" + windowsNamespacePurgeTestGatewaySID + ")", true},
		{"O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", true},
		{"O:BUG:BUD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", false},
		{"O:SYG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)", false},
	} {
		actual, err := windows.SecurityDescriptorFromString(tc.sddl)
		if err != nil {
			t.Fatal(err)
		}
		matched := false
		for _, candidate := range descriptors.files {
			equal, err := windowsNamespacePurgeDescriptorsEqual(actual, candidate)
			if err != nil {
				t.Fatal(err)
			}
			matched = matched || equal
		}
		if matched != tc.want {
			t.Errorf("%s accepted=%t, want %t", tc.sddl, matched, tc.want)
		}
	}
}

func TestPurgeWindowsNamespaceRootRejectsForeignDescriptor(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	foreign := filepath.Join(root, "foreign.txt")
	if err := os.WriteFile(foreign, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}

	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		!strings.Contains(strings.ToLower(err.Error()), "foreign descriptor") {
		t.Fatalf("foreign-descriptor purge report=%#v error=%v", report, err)
	}
	if got, readErr := os.ReadFile(foreign); readErr != nil || string(got) != "preserve" {
		t.Fatalf("foreign file changed: %q, %v", got, readErr)
	}
}

func TestPurgeWindowsNamespaceStateRootDeletesACLDriftedChild(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	nested := filepath.Join(root, "runtime")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(nested, "foreign-acl.bin")
	if err := os.WriteFile(child, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Deny the current account file-data reads without denying DACL repair,
	// so a failed purge can still restore this isolated test fixture.
	t.Cleanup(func() {
		if _, err := os.Lstat(child); err == nil {
			if err := protectWindowsTargetsManifestObject(child, false); err != nil {
				t.Errorf("restore test child ACL: %v", err)
			}
		}
	})
	// GAP-0898: an elevated session can hold SeBackupPrivilege enabled (the
	// AD-joined stack B host does over SSH), and Go opens every file with
	// backup semantics, so the deny below was not observable there. Disable
	// both privileges for the test, as LocalSystem holds them, so the fixture
	// proves its deny and the purge must enable its own scoped privilege.
	disableWindowsProcessPrivilegesForTest(t, "SeBackupPrivilege", "SeRestorePrivilege")
	setWindowsSelfDenyDACL(t, child, currentWindowsTestSID(t), windows.FILE_READ_DATA)
	if _, err := os.ReadFile(child); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("ACL-drifted child read error = %v, want access denied", err)
	}
	// Neither child has a canonical descriptor. The identity-bound StateRoot
	// mode may inspect and delete them with narrowly scoped backup privileges.
	request.ValidateOnly = true
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("validate ACL-drifted StateRoot report=%#v error=%v", report, err)
	}
	request.ValidateOnly = false
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || !report.Removed || report.EntriesRemoved != 3 {
		t.Fatalf("state purge of ACL-drifted children report=%#v error=%v", report, err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state purge root remains: %v", err)
	}
}

func TestPurgeWindowsNamespaceInstallRootSealsThenDeletesACLDriftedTree(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeInstallRootScope
	windowsNamespacePurgeInstallRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeInstallRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallInstallPurge
	request.Operation = WindowsNamespacePurgeOperationSealOnly
	nested := filepath.Join(root, "bin")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(nested, "gateway.exe")
	if err := os.WriteFile(child, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// GAP-0898: an elevated session can hold SeBackupPrivilege enabled (the
	// AD-joined stack B host does over SSH), and Go opens every file with
	// backup semantics, so the deny below was not observable there. Disable
	// both privileges for the test, as LocalSystem holds them, so the fixture
	// proves its deny and the purge must enable its own scoped privilege.
	disableWindowsProcessPrivilegesForTest(t, "SeBackupPrivilege", "SeRestorePrivilege")
	setWindowsSelfDenyDACL(t, child, currentWindowsTestSID(t), windows.FILE_READ_DATA)
	if _, err := os.ReadFile(child); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("fixture did not deny child data read: %v", err)
	}
	t.Cleanup(func() {
		if _, err := os.Lstat(child); err == nil {
			if err := protectWindowsTargetsManifestObject(child, false); err != nil {
				t.Errorf("restore install child fixture ACL: %v", err)
			}
		}
	})
	request.ValidateOnly = true
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("validate install seal report=%#v error=%v", report, err)
	}
	request.ValidateOnly = false
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("seal InstallRoot report=%#v error=%v", report, err)
	}
	if content, err := os.ReadFile(child); err != nil || string(content) != "payload" {
		t.Fatalf("sealed child is unreadable: %q, %v", content, err)
	}
	// A retry after partial finalization must be harmless.
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("repeat seal InstallRoot report=%#v error=%v", report, err)
	}
	request.Operation = WindowsNamespacePurgeOperationDelete
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || !report.Removed || report.EntriesRemoved != 3 {
		t.Fatalf("delete sealed InstallRoot report=%#v error=%v", report, err)
	}
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("repeat delete InstallRoot report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceInstallRootRejectsSocketPathSymlink(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeInstallRootScope
	windowsNamespacePurgeInstallRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeInstallRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallInstallPurge
	request.Operation = WindowsNamespacePurgeOperationDelete
	ipc := filepath.Join(root, "ipc")
	if err := os.Mkdir(ipc, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside.sock")
	if err := os.WriteFile(outside, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, outside, filepath.Join(ipc, "defenseclaw_ipc.sock"))
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		!strings.Contains(strings.ToLower(err.Error()), "reparse") {
		t.Fatalf("InstallRoot accepted socket-path symlink: report=%#v error=%v", report, err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "preserve" {
		t.Fatalf("outside symlink target changed: %q, %v", data, err)
	}
}

func TestPurgeWindowsNamespaceStateRootDeletesACLDeniedRoot(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	t.Cleanup(func() {
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
			return
		}
		descriptor, err := windowsTargetsManifestCanonicalDescriptor(true)
		if err != nil {
			t.Errorf("build root ACL for fixture cleanup: %v", err)
			return
		}
		acl, _, err := descriptor.DACL()
		if err != nil {
			t.Errorf("read root ACL for fixture cleanup: %v", err)
			return
		}
		extended, err := winpath.Extended(root)
		if err != nil {
			t.Errorf("extend root path for fixture cleanup: %v", err)
			return
		}
		if err := windows.SetNamedSecurityInfo(
			extended,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil, nil, acl, nil,
		); err != nil {
			t.Errorf("restore root ACL after fixture: %v", err)
		}
	})
	setWindowsSelfDenyDACL(
		t,
		root,
		currentWindowsTestSID(t),
		windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY,
	)
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || !report.Removed || report.EntriesRemoved != 1 {
		t.Fatalf("ACL-denied StateRoot purge report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceStateRootRejectsHardLinkedChild(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	outside := filepath.Join(filepath.Dir(root), "outside.bin")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(root, "linked.bin")); err != nil {
		t.Fatalf("create hard-link fixture: %v", err)
	}
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 ||
		!strings.Contains(strings.ToLower(err.Error()), "hard link") {
		t.Fatalf("hard-linked StateRoot purge report=%#v error=%v", report, err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "outside" {
		t.Fatalf("outside hard-link peer changed: %q, %v", got, err)
	}
}

func TestPurgeWindowsNamespaceStateRootRejectsReparseChild(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	outside := filepath.Join(filepath.Dir(root), "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, outside, filepath.Join(root, "redirect"))
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("reparse StateRoot purge report=%#v error=%v", report, err)
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "preserve" {
		t.Fatalf("reparse target changed: %q, %v", got, err)
	}
}

func TestPurgeWindowsNamespaceStateRootAbsentRecordedIdentityIsIdempotent(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	if err := os.Remove(root); err != nil {
		t.Fatalf("remove test root before resume: %v", err)
	}
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("absent StateRoot resume report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceStateRootAbsentParentIsIdempotent(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	if err := os.Remove(root); err != nil {
		t.Fatalf("remove test root before resume: %v", err)
	}
	if err := os.Remove(filepath.Dir(root)); err != nil {
		t.Fatalf("remove former test parent before resume: %v", err)
	}
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("absent StateRoot parent resume report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceStateRootRejectsWrongIdentity(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	oldScope := windowsNamespacePurgeStateRootScope
	windowsNamespacePurgeStateRootScope = func(string, string) error { return nil }
	t.Cleanup(func() { windowsNamespacePurgeStateRootScope = oldScope })
	request.Mode = WindowsNamespacePurgeModeUninstallStatePurge
	request.ExpectedIdentity = differentWindowsNamespacePurgeIdentity(request.ExpectedIdentity)
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("wrong-identity StateRoot purge report=%#v error=%v", report, err)
	}
	if _, statErr := os.Lstat(root); statErr != nil {
		t.Fatalf("wrong-identity StateRoot was removed: %v", statErr)
	}
}

func TestPurgeWindowsNamespaceRootRejectsWrongIdentityAndAbsentClaims(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	request.ExpectedIdentity = differentWindowsNamespacePurgeIdentity(request.ExpectedIdentity)
	request.ValidateOnly = false
	report, err := PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("wrong-identity purge report=%#v error=%v", report, err)
	}
	if _, statErr := os.Stat(root); statErr != nil {
		t.Fatalf("wrong-identity root was removed: %v", statErr)
	}

	request.ExpectedIdentity = ""
	report, err = PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("present absent-claim report=%#v error=%v", report, err)
	}

	absent := filepath.Join(filepath.Dir(root), "absent")
	request.Root = absent
	report, err = PurgeWindowsNamespaceRoot(request)
	if err != nil || !report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("absent no-op report=%#v error=%v", report, err)
	}
	request.ExpectedIdentity = "00000000:0000000000000000"
	report, err = PurgeWindowsNamespaceRoot(request)
	if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
		t.Fatalf("missing authenticated-root report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceRootDetectsPostPinNameRace(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	request.ValidateOnly = false
	created := false
	windowsNamespacePurgePostPin = func(_ string) error {
		if err := os.WriteFile(filepath.Join(root, "late.txt"), []byte("late"), 0o600); err != nil {
			// A sharing denial is an equally safe outcome: the pinned root
			// prevented the competing namespace write entirely.
			return nil
		}
		created = true
		return nil
	}
	t.Cleanup(func() { windowsNamespacePurgePostPin = nil })
	report, err := PurgeWindowsNamespaceRoot(request)
	if created {
		if err == nil || report.OK || report.Removed || report.EntriesRemoved != 0 {
			t.Fatalf("post-pin race report=%#v error=%v", report, err)
		}
		if _, statErr := os.Stat(filepath.Join(root, "late.txt")); statErr != nil {
			t.Fatalf("post-pin race fixture was unexpectedly removed: %v", statErr)
		}
	} else if err != nil || !report.OK || !report.Removed || report.EntriesRemoved != 1 {
		t.Fatalf("sharing-denied race report=%#v error=%v", report, err)
	}
}

func TestPurgeWindowsNamespaceRootPinsRootAgainstRename(t *testing.T) {
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	request.ValidateOnly = false
	renameDenied := false
	windowsNamespacePurgePostPin = func(_ string) error {
		err := os.Rename(root, root+"-moved")
		if err == nil {
			return fmt.Errorf("root rename unexpectedly succeeded")
		}
		renameDenied = true
		return nil
	}
	t.Cleanup(func() { windowsNamespacePurgePostPin = nil })
	report, err := PurgeWindowsNamespaceRoot(request)
	if err != nil || !renameDenied || !report.OK || !report.Removed || report.EntriesRemoved != 1 {
		t.Fatalf("rename-pinned purge report=%#v denied=%v error=%v", report, renameDenied, err)
	}
}

func newWindowsNamespacePurgeTestTree(t *testing.T) (WindowsNamespacePurgeRequest, string) {
	t.Helper()
	request, root := newWindowsNamespacePurgeEmptyTestRoot(t)
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(nested, "payload.bin")
	if err := os.WriteFile(payload, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsTargetsManifestObject(payload, false); err != nil {
		t.Fatalf("protect test payload: %v", err)
	}
	if err := protectWindowsTargetsManifestObject(nested, true); err != nil {
		t.Fatalf("protect test directory: %v", err)
	}
	return request, root
}

func newWindowsNamespacePurgeEmptyTestRoot(t *testing.T) (WindowsNamespacePurgeRequest, string) {
	t.Helper()
	if err := requireWindowsEnterpriseAdministrator(); err != nil {
		t.Skipf("native namespace purge test requires elevation: %v", err)
	}
	oldAncestorTrust := windowsNamespacePurgeAncestorTrust
	oldRootScope := windowsNamespacePurgeRootScope
	windowsNamespacePurgeAncestorTrust = func(string) error { return nil }
	windowsNamespacePurgeRootScope = func(string, string) error { return nil }
	t.Cleanup(func() {
		windowsNamespacePurgeAncestorTrust = oldAncestorTrust
		windowsNamespacePurgeRootScope = oldRootScope
	})

	root := filepath.Join(t.TempDir(), "managed-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsTargetsManifestObject(root, true); err != nil {
		t.Fatalf("protect test root: %v", err)
	}
	handle, err := openWindowsTargetsManifestObject(
		root,
		true,
		windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
	)
	if err != nil {
		t.Fatal(err)
	}
	identity, identityErr := windowsManagedRuntimeHandleIdentity(handle, true)
	closeErr := windows.CloseHandle(handle)
	if identityErr != nil {
		t.Fatal(identityErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	return WindowsNamespacePurgeRequest{
		SchemaVersion:     WindowsNamespacePurgeSchemaVersion,
		Root:              root,
		ExpectedIdentity:  identity,
		GatewayServiceSID: windowsNamespacePurgeTestGatewaySID,
	}, root
}

func differentWindowsNamespacePurgeIdentity(identity string) string {
	if strings.HasPrefix(identity, "0") {
		return "1" + identity[1:]
	}
	return "0" + identity[1:]
}

// rel-1-0-10 GAP-2332: the refusal names the program that holds the entry
// when Restart Manager can tell, here this test process itself.
func TestPurgeWindowsNamespaceRootNamesTheHolder(t *testing.T) {
	request, root := newWindowsNamespacePurgeTestTree(t)
	shortenWindowsNamespacePurgeSharingWait(t, 200*time.Millisecond)
	payload := filepath.Join(root, "nested", "payload.bin")
	handle, err := openWindowsTargetsManifestObject(payload, false, windows.GENERIC_READ)
	if err != nil {
		t.Fatalf("open ordinary shared read handle: %v", err)
	}
	defer windows.CloseHandle(handle)
	request.ValidateOnly = false
	_, err = PurgeWindowsNamespaceRoot(request)
	if err == nil {
		t.Fatal("purge of a held tree succeeded")
	}
	holder := fmt.Sprintf("(PID %d)", os.Getpid())
	if len(windowsNamespacePurgeHolders(payload)) == 0 {
		// Restart Manager cannot tell here; the text keeps "another program".
		if !strings.Contains(err.Error(), payload+" is held open by another program") {
			t.Fatalf("purge error without a holder: %v", err)
		}
		return
	}
	if !strings.Contains(err.Error(), payload+" is held open by ") || !strings.Contains(err.Error(), holder) {
		t.Fatalf("purge error does not name the holder %s: %v", holder, err)
	}
}
