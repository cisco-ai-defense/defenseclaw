//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A rule-pack folder only SYSTEM and Administrators can read passed Setup's
// LocalSystem preflight, and the gateway service then failed to start
// (WIN-R1-21).
func TestValidateServiceCanReadTreeNamesAnUnreadableRulePack(t *testing.T) {
	parent := t.TempDir()
	previousParents := serviceReadParents
	t.Cleanup(func() { serviceReadParents = previousParents })
	serviceReadParents = func(string) []string { return []string{parent} }
	if got := previousParents(`C:\a\b`); len(got) != 2 || got[0] != `C:\a` || got[1] != `C:\` {
		t.Fatalf("parents of C:\\a\\b = %q", got)
	}
	root := filepath.Join(parent, "pack")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rules.yaml"), []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setDACL := func(sddl string, paths ...string) {
		t.Helper()
		descriptor, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := descriptor.DACL()
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	const account = `NT SERVICE\TrustedInstaller`
	tree := []string{root, filepath.Join(root, "rules.yaml")}
	const readableParent = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
	setDACL(readableParent, parent)
	setDACL("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", tree...)
	err := ValidateServiceCanReadTree(root, "guardrail.rule_pack_dir", account)
	// The example icacls command is copyable as is: single backslashes
	// (GAP-1477), not Go-quoted ones. It grants the service SID derived from
	// the name. icacls refuses that SID with error 1332 until the service
	// exists (#1251, GAP-0087), so the message also carries the PowerShell form.
	serviceSID := "*" + WindowsServiceSIDString("TrustedInstaller")
	if err == nil || !strings.Contains(err.Error(), "cannot read") || !strings.Contains(err.Error(), account) ||
		!strings.Contains(err.Error(), `icacls "`+root+`" /grant "`+serviceSID+`:(OI)(CI)RX"`) ||
		!strings.Contains(err.Error(), "error 1332 until the service exists") ||
		!strings.Contains(strings.Join(printedGrantScripts(t, err.Error()), "\n"), "SecurityIdentifier]::new('"+strings.TrimPrefix(serviceSID, "*")+"'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit'") {
		t.Fatalf("admin-only rule pack: %v", err)
	}
	setDACL("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", tree...)
	if err := ValidateServiceCanReadTree(root, "guardrail.rule_pack_dir", account); err != nil {
		t.Fatalf("rule pack readable by Users: %v", err)
	}
	// GAP-1112: icacls /inheritance:r /T on the pack folder left each file
	// an empty protected DACL; the remedy must reach files, which a grant
	// with /T does not.
	setDACL("D:P", tree[1])
	err = ValidateServiceCanReadTree(root, "guardrail.rule_pack_dir", account)
	setDACL("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", tree[1])
	if err == nil || !strings.Contains(err.Error(), "cannot read "+tree[1]) ||
		!strings.Contains(err.Error(), `icacls "`+root+`\*" /reset /T /C`) {
		t.Fatalf("pack file with an empty DACL: %v", err)
	}
	// A locked staging folder above a readable pack: traverse and read
	// control (RC,X) are not enough, the gateway lists the parent too.
	setDACL("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x20020;;;BU)", parent)
	err = ValidateServiceCanReadTree(root, "guardrail.rule_pack_dir", account)
	if err == nil || !strings.Contains(err.Error(), "parent folder "+parent) ||
		!strings.Contains(err.Error(), `icacls "`+parent+`" /grant "`+serviceSID+`:RX"`) ||
		!strings.Contains(strings.Join(printedGrantScripts(t, err.Error()), "\n"), "SecurityIdentifier]::new('"+strings.TrimPrefix(serviceSID, "*")+"'), 'ReadAndExecute', 'None'") {
		t.Fatalf("pack under a locked parent: %v", err)
	}
	setDACL(readableParent, parent)
	if err := ValidateServiceCanReadTree(root, "guardrail.rule_pack_dir", account); err != nil {
		t.Fatalf("parent readable by Users: %v", err)
	}
	// GAP-1118: a jsonl destination needs the service to create files in
	// its folder; Read & execute is not enough.
	sink := filepath.Join(root, "sink.jsonl")
	if err := ValidateServiceCanWriteFile(sink, account); err == nil || !strings.Contains(err.Error(), "cannot create files in "+root) {
		t.Fatalf("folder the service can only read: %v", err)
	}
	setDACL("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301ff;;;BU)", root)
	if err := ValidateServiceCanWriteFile(sink, account); err != nil {
		t.Fatalf("folder the service may modify: %v", err)
	}
}

// GAP-1492: a JSONL destination folder whose DACL Setup cannot read is not
// a folder the gateway service can write: the preflight refuses it and
// names the folder, instead of counting the unread DACL as access.
func TestValidateServiceCanWriteFileRefusesAnUnreadableDACL(t *testing.T) {
	folder := t.TempDir()
	previous := serviceReadDACL
	t.Cleanup(func() { serviceReadDACL = previous })
	serviceReadDACL = func(path string) (*windows.ACL, error) {
		if strings.EqualFold(filepath.Clean(path), filepath.Clean(folder)) {
			return nil, windows.ERROR_ACCESS_DENIED
		}
		return previous(path)
	}
	err := ValidateServiceCanWriteFile(filepath.Join(folder, "audit.jsonl"), `NT SERVICE\TrustedInstaller`)
	if err == nil || !strings.Contains(err.Error(), "cannot read the permissions of "+folder) {
		t.Fatalf("unreadable destination folder DACL: %v", err)
	}
}

// A service may append and create files but still be unable to rotate or
// prune them (GAP-1123). Rotation needs FILE_DELETE_CHILD on the folder or
// DELETE on the files, which the documented Modify (OI)(CI) grant gives.
func TestValidateServiceCanWriteFileRequiresRotationPermission(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "audit.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setDACL := func(path, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	const account = `NT SERVICE\TrustedInstaller`
	// Folder: list, create, read attributes/control. File: append and read
	// attributes/control. Neither grants deletion.
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x20083;;;BU)")
	setDACL(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x20084;;;BU)")
	if err := ValidateServiceCanWriteFile(path, account); err == nil {
		t.Fatal("accepted a JSONL destination that cannot rotate")
	}
	// Modify (0x1301bf, no FILE_DELETE_CHILD) with (OI)(CI) on the folder.
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1301bf;;;BU)")
	if err := ValidateServiceCanWriteFile(path, account); err == nil || !strings.Contains(err.Error(), "cannot rotate "+path) {
		t.Fatalf("pre-created file without Delete in a Modify folder: %v", err)
	}
	setDACL(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;BU)")
	if err := ValidateServiceCanWriteFile(path, account); err != nil {
		t.Fatalf("Modify folder with a pre-created file: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := ValidateServiceCanWriteFile(path, account); err != nil {
		t.Fatalf("Modify folder without a file: %v", err)
	}
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x20083;;;BU)")
	if err := ValidateServiceCanWriteFile(path, account); err == nil {
		t.Fatal("accepted a create-only folder")
	}
	// GAP-1431: a CREATOR OWNER entry passes DELETE on to the files the
	// service creates there; one that does not reach files does not.
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x20083;;;BU)(A;OIIO;SD;;;CO)")
	if err := ValidateServiceCanWriteFile(path, account); err != nil {
		t.Fatalf("create-only folder with CREATOR OWNER Delete for new files: %v", err)
	}
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x20083;;;BU)(A;CIIO;SD;;;CO)")
	if err := ValidateServiceCanWriteFile(path, account); err == nil {
		t.Fatal("accepted CREATOR OWNER Delete that only subfolders inherit")
	}
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x200c3;;;BU)")
	if err := ValidateServiceCanWriteFile(path, account); err != nil {
		t.Fatalf("folder permits rotation and pruning: %v", err)
	}
}

// GAP-1432: compression reads each rotated file back. An existing file that
// lets the service append to, rotate and prune it but not read it passes the
// write check and fails the read-back check; Modify on it passes both. A
// missing file passes even in a folder that passes no read to its files: the
// gateway creates it with a protected DACL that gives the service full access.
func TestValidateServiceCanReadRotatedFileRequiresReadData(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "audit.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setDACL := func(path, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	const account = `NT SERVICE\TrustedInstaller`
	// Modify on the folder itself; its files get Modify without read data.
	setDACL(folder, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;BU)(A;OIIO;0x1301b6;;;BU)")
	setDACL(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301b6;;;BU)")
	if err := ValidateServiceCanWriteFile(path, account); err != nil {
		t.Fatalf("write check: %v", err)
	}
	if err := ValidateServiceCanReadRotatedFile(path, account); err == nil || !strings.Contains(err.Error(), "cannot read back "+path) {
		t.Fatalf("accepted an existing file the service cannot read back: %v", err)
	}
	setDACL(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;BU)")
	if err := ValidateServiceCanReadRotatedFile(path, account); err != nil {
		t.Fatalf("Modify on the file: %v", err)
	}
	// The gateway creates a missing file itself, readable by the service.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := ValidateServiceCanWriteFile(path, account); err != nil {
		t.Fatalf("write check, missing file: %v", err)
	}
	if err := ValidateServiceCanReadRotatedFile(path, account); err != nil {
		t.Fatalf("refused a missing file the gateway would create readable: %v", err)
	}
}

// A missing destination folder still needs the service to create it in the
// nearest existing parent, and the folders it creates must let it create the
// rest of the path (GAP-1328).
func TestValidateServiceCanWriteFileChecksMissingFolderParent(t *testing.T) {
	parent := t.TempDir()
	setDACL := func(sddl string) {
		t.Helper()
		descriptor, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := descriptor.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	const account = `NT SERVICE\TrustedInstaller`
	sink := filepath.Join(parent, "new", "nested", "audit.jsonl")
	setDACL("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err := ValidateServiceCanWriteFile(sink, account); err == nil || !strings.Contains(err.Error(), "cannot create a folder in "+parent) {
		t.Fatalf("missing JSONL folder under admin-only parent: %v", err)
	}
	// A this-folder-only create-subfolder grant lets the service create new
	// but not new\nested, which inherits only the SYSTEM and Administrators
	// entries.
	setDACL("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x20085;;;BU)")
	if err := ValidateServiceCanWriteFile(sink, account); err == nil || !strings.Contains(err.Error(), `icacls "`+parent+`" /grant`) {
		t.Fatalf("missing folders the service could not finish creating: %v", err)
	}
	setDACL("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1301ff;;;BU)")
	if err := ValidateServiceCanWriteFile(sink, account); err != nil {
		t.Fatalf("service may create the missing folder: %v", err)
	}
}

// GAP-2416: ValidateServiceCanReadTree fans out NTFS DACL checks across bounded
// workers while preserving deterministic walk-order error reporting and
// rejecting every unreadable file in the tree.
func TestValidateServiceCanReadTreeParallelWorkersMatchSerialContract(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "runtime")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	setDACL := func(sddl string, targets ...string) {
		t.Helper()
		descriptor, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := descriptor.DACL()
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range targets {
			if err := windows.SetNamedSecurityInfo(target, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	const readable = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	setDACL(readable, parent, root)
	var files []string
	for _, sub := range []string{"a", "b", "c", "d"} {
		dir := filepath.Join(root, sub)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		setDACL(readable, dir)
		for _, name := range []string{"01.py", "02.py", "03.py", "04.py"} {
			file := filepath.Join(dir, name)
			if err := os.WriteFile(file, []byte("# ok\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			setDACL(readable, file)
			files = append(files, file)
		}
	}
	previousParents := serviceReadParents
	serviceReadParents = func(string) []string { return []string{parent} }
	t.Cleanup(func() { serviceReadParents = previousParents })

	const account = `NT SERVICE\TrustedInstaller`
	if err := ValidateServiceCanReadTree(root, "scanner runtime", account); err != nil {
		t.Fatalf("clean tree refused: %v", err)
	}

	badFirst := files[2]
	badSecond := files[len(files)-1]
	setDACL("D:P", badFirst, badSecond)
	t.Cleanup(func() { setDACL(readable, badFirst, badSecond) })

	prevWorkers := runtimeCodeTreeWorkers
	t.Cleanup(func() { runtimeCodeTreeWorkers = prevWorkers })
	runtimeCodeTreeWorkers = func() int { return 1 }
	serialErr := ValidateServiceCanReadTree(root, "scanner runtime", account)
	if serialErr == nil || !strings.Contains(serialErr.Error(), "cannot read "+badFirst) {
		t.Fatalf("serial check = %v, want error naming %s", serialErr, badFirst)
	}
	runtimeCodeTreeWorkers = func() int { return 8 }
	parallelErr := ValidateServiceCanReadTree(root, "scanner runtime", account)
	if parallelErr == nil || parallelErr.Error() != serialErr.Error() {
		t.Fatalf("parallel check = %v, want deterministic serial error %v", parallelErr, serialErr)
	}
}
