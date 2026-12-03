// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package managed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// pinRightsOnlyOwnDescriptorForTest judges only the file's own descriptor
// when the standalone walk does not trust the temp folders above it (a
// standard user's profile), so the heal's own rules are still exercised.
func pinRightsOnlyOwnDescriptorForTest(t *testing.T) {
	t.Helper()
	leaf, strict := rightsOnlyLeafDrift, rightsOnlyStrictCheck
	t.Cleanup(func() { rightsOnlyLeafDrift, rightsOnlyStrictCheck = leaf, strict })
	rightsOnlyLeafDrift = func(path, _ string) *UntrustedPrincipalError {
		result, err := AssessCanonical(path, ObjectConfigFile, CanonicalOptions{Quiet: true})
		if err != nil || result.Outcome != CanonicalBoundary {
			return nil
		}
		return &UntrustedPrincipalError{Path: path, SID: "S-1-5-32-545"}
	}
	rightsOnlyStrictCheck = func(path, label string) error {
		if rightsOnlyLeafDrift(path, label) != nil {
			return errors.New("an untrusted account can write " + path)
		}
		return nil
	}
}

// rightsOnlyFixture is a standalone file with DefenseClaw's bytes whose only
// drift is a BUILTIN\Users write grant on the file itself, the GAP-2388 case
// (icacls /grant Users:(M)). It returns the path, its record, a count of
// publish calls and a publish that writes a new file object the way the
// canonical writers do. realChain reports whether the standalone walk trusts
// the folders above it.
func rightsOnlyFixture(t *testing.T) (path, record string, calls *int, publish func([]byte) error, realChain bool) {
	t.Helper()
	requireElevatedTrustFixture(t, "the heal is an administrator's or LocalSystem's")
	pinTrustProfileForTest(t, true)
	previous := rightsOnlyHealToken
	t.Cleanup(func() { rightsOnlyHealToken = previous })
	rightsOnlyHealToken = func() bool { return true }
	path = driftedPolicyFileForTest(t, "requirements.toml")
	realChain = StandaloneFileLeafDrift(path, "fixture") != nil
	if !realChain {
		pinRightsOnlyOwnDescriptorForTest(t)
		if rightsOnlyLeafDrift(path, "fixture") == nil {
			t.Fatal("the fixture's Users write grant is not drift on its own descriptor")
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	count := 0
	publish = func(verified []byte) error {
		count++
		fresh := path + ".heal"
		if err := os.WriteFile(fresh, verified, 0o600); err != nil {
			return err
		}
		setTestFileDACL(t, fresh, testDACL(t, canonicalTestDACL), true)
		source, err := windows.UTF16PtrFromString(fresh)
		if err != nil {
			return err
		}
		target, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		return windows.MoveFileEx(source, target, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	}
	return path, "sha256:" + hex.EncodeToString(sum[:]), &count, publish, realChain
}

func fileIDForTest(t *testing.T, path string) [2]uint32 {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		t.Fatal(err)
	}
	return [2]uint32{info.FileIndexHigh, info.FileIndexLow}
}

// rel-1-0-10 GAP-2388: a Users write grant on a recorded standalone file whose
// bytes still match the record is healed: a new object with the same bytes
// and the strict descriptor takes the name, the strict check passes again,
// and a second pass finds nothing to do.
func TestGAP2388RightsOnlyDriftIsHealedWithANewObject(t *testing.T) {
	path, record, calls, publish, realChain := rightsOnlyFixture(t)
	t.Logf("standalone walk trusts the temp folders: %v", realChain)
	before := fileIDForTest(t, path)
	var recorded []RightsOnlyHealed
	t.Cleanup(RecordRightsOnlyHeals(func(h RightsOnlyHealed) { recorded = append(recorded, h) }))
	heal := RightsOnlyHeal{Path: path, Label: "fixture", Record: record, Limit: 1 << 20, Publish: publish}
	healed, err := HealStandaloneRightsOnlyDrift(heal)
	if err != nil || !healed || *calls != 1 {
		t.Fatalf("heal = %v %v (publish calls %d), want healed", healed, err, *calls)
	}
	if len(recorded) != 1 || recorded[0].Path != path || recorded[0].Label != "fixture" || recorded[0].Removed == "" {
		t.Fatalf("recorded heals %+v, want this one for the audit trail", recorded)
	}
	if err := rightsOnlyStrictCheck(path, "fixture"); err != nil {
		t.Fatalf("strict check after the heal: %v", err)
	}
	if fileIDForTest(t, path) == before {
		t.Fatal("the heal re-stamped the old object in place; it must publish a new one")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "ok" {
		t.Fatalf("content after the heal = %q %v", got, err)
	}
	if healed, err := HealStandaloneRightsOnlyDrift(heal); healed || err != nil || *calls != 1 || len(recorded) != 1 {
		t.Fatalf("second heal = %v %v (publish calls %d, recorded %d), want nothing", healed, err, *calls, len(recorded))
	}
}

// Content drift keeps the GAP-0651 refusal: a record of other bytes is never
// published, and the file stays refused.
func TestGAP2388ContentDriftIsNotHealed(t *testing.T) {
	path, _, calls, publish, _ := rightsOnlyFixture(t)
	other := sha256.Sum256([]byte("ok!"))
	recorded := 0
	t.Cleanup(RecordRightsOnlyHeals(func(RightsOnlyHealed) { recorded++ }))
	healed, err := HealStandaloneRightsOnlyDrift(RightsOnlyHeal{Path: path, Label: "fixture", Record: hex.EncodeToString(other[:]), Limit: 1 << 20, Publish: publish})
	if healed || !errors.Is(err, ErrRightsOnlyContentDrift) || *calls != 0 || recorded != 0 {
		t.Fatalf("heal = %v %v (publish calls %d), want the content drift refusal", healed, err, *calls)
	}
	if rightsOnlyStrictCheck(path, "fixture") == nil {
		t.Fatal("the drifted file became trusted without a heal")
	}
}

// No heal without a record, past the read limit, with a writer holding the
// file open, for a token that may not repair, or outside the standalone
// profile (Secure Client keeps its own repair).
func TestGAP2388RightsOnlyHealRefusals(t *testing.T) {
	cases := map[string]func(t *testing.T, h *RightsOnlyHeal) bool{
		"no record":      func(t *testing.T, h *RightsOnlyHeal) bool { h.Record = ""; return false },
		"bad record":     func(t *testing.T, h *RightsOnlyHeal) bool { h.Record = strings.Repeat("z", 64); return false },
		"over the limit": func(t *testing.T, h *RightsOnlyHeal) bool { h.Limit = 1; return true },
		"held for writing": func(t *testing.T, h *RightsOnlyHeal) bool {
			openRetainedHandleForTest(t, h.Path, windows.GENERIC_WRITE)
			return true
		},
		"token may not repair": func(t *testing.T, h *RightsOnlyHeal) bool {
			rightsOnlyHealToken = func() bool { return false }
			return false
		},
		"secure client": func(t *testing.T, h *RightsOnlyHeal) bool { pinTrustProfileForTest(t, false); return false },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			path, record, calls, publish, _ := rightsOnlyFixture(t)
			h := RightsOnlyHeal{Path: path, Label: "fixture", Record: record, Limit: 1 << 20, Publish: publish}
			wantErr := mutate(t, &h)
			healed, err := HealStandaloneRightsOnlyDrift(h)
			if healed || *calls != 0 || (err != nil) != wantErr {
				t.Fatalf("heal = %v %v (publish calls %d), want no heal (error %v)", healed, err, *calls, wantErr)
			}
		})
	}
}

// The read under the heal refuses a leaf that is a link (a symbolic link at
// the file's name is opened as itself, never followed) and a file with a
// second name (a hard link elsewhere could change the same bytes later). The
// leaf verdict is pinned to drift, so the read's own refusal is what holds.
func TestGAP2388LinkedLeafIsNotHealed(t *testing.T) {
	for name, c := range map[string]struct {
		link func(t *testing.T, path string) string
		want string
	}{
		"symbolic link at the leaf": {
			link: func(t *testing.T, path string) string {
				link := path + ".link"
				if err := os.Symlink(path, link); err != nil {
					t.Skipf("cannot create a symbolic link here: %v", err)
				}
				return link
			},
			want: "not a plain file",
		},
		"second name": {
			link: func(t *testing.T, path string) string {
				from, err := windows.UTF16PtrFromString(path + ".second")
				if err != nil {
					t.Fatal(err)
				}
				to, err := windows.UTF16PtrFromString(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := windows.CreateHardLink(from, to, 0); err != nil {
					t.Fatalf("create a second name: %v", err)
				}
				return path
			},
			want: "has 2 names",
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, record, calls, publish, _ := rightsOnlyFixture(t)
			leaf := rightsOnlyLeafDrift
			t.Cleanup(func() { rightsOnlyLeafDrift = leaf })
			rightsOnlyLeafDrift = func(path, _ string) *UntrustedPrincipalError {
				return &UntrustedPrincipalError{Path: path, SID: "S-1-5-32-545"}
			}
			target := c.link(t, path)
			healed, err := HealStandaloneRightsOnlyDrift(RightsOnlyHeal{Path: target, Label: "fixture", Record: record, Limit: 1 << 20, Publish: publish})
			if healed || *calls != 0 || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("heal = %v %v (publish calls %d), want the %q refusal", healed, err, *calls, c.want)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != "ok" {
				t.Fatalf("content after the refusal = %q %v", got, err)
			}
		})
	}
}

// A drifted folder above the file is never healed: a new file in it is no
// safer. Only the real standalone walk judges folders.
func TestGAP2388FolderDriftIsNotHealed(t *testing.T) {
	_, _, calls, _, realChain := rightsOnlyFixture(t)
	if !realChain {
		t.Skip("the standalone walk does not trust the temp folders here, so folder drift cannot be told from them")
	}
	dir := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	setTestFileDACL(t, path, testDACL(t, canonicalTestDACL), true)
	setTestFileDACL(t, dir, testDACL(t, usersWriteDACL), true)
	sum := sha256.Sum256([]byte("ok"))
	healed, err := HealStandaloneRightsOnlyDrift(RightsOnlyHeal{Path: path, Label: "fixture", Record: hex.EncodeToString(sum[:]), Limit: 1 << 20,
		Publish: func([]byte) error { *calls++; return nil }})
	if healed || err != nil || *calls != 0 {
		t.Fatalf("heal = %v %v (publish calls %d), want no heal under a drifted folder", healed, err, *calls)
	}
}
