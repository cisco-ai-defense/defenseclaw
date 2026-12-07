// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winpath

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCurrentUserKnownFolderPathIgnoresProcessEnvironmentOverrides(t *testing.T) {
	wantProfile, err := CurrentUserKnownFolderPath(windows.FOLDERID_Profile)
	if err != nil {
		t.Fatal(err)
	}
	wantLocal, err := CurrentUserKnownFolderPath(windows.FOLDERID_LocalAppData)
	if err != nil {
		t.Fatal(err)
	}
	foreignProfile := t.TempDir()
	for name, value := range map[string]string{
		"USERPROFILE":  foreignProfile,
		"HOME":         foreignProfile,
		"LOCALAPPDATA": filepath.Join(foreignProfile, "AppData", "Local"),
		"APPDATA":      filepath.Join(foreignProfile, "AppData", "Roaming"),
	} {
		t.Setenv(name, value)
	}
	gotProfile, err := CurrentUserKnownFolderPath(windows.FOLDERID_Profile)
	if err != nil {
		t.Fatal(err)
	}
	gotLocal, err := CurrentUserKnownFolderPath(windows.FOLDERID_LocalAppData)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Clean(gotProfile), filepath.Clean(wantProfile)) {
		t.Fatalf("token-bound profile changed with process environment: got %q, want %q", gotProfile, wantProfile)
	}
	if !strings.EqualFold(filepath.Clean(gotLocal), filepath.Clean(wantLocal)) {
		t.Fatalf("token-bound LocalAppData changed with process environment: got %q, want %q", gotLocal, wantLocal)
	}
}

func TestCurrentUserKnownFolderPathDisablesPackageRedirection(t *testing.T) {
	want, err := CurrentUserKnownFolderPathWithFlags(
		windows.FOLDERID_LocalAppData,
		windows.KF_FLAG_NO_PACKAGE_REDIRECTION,
	)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CurrentUserKnownFolderPath(windows.FOLDERID_LocalAppData)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(want)) {
		t.Fatalf("current-token LocalAppData = %q, want unredirected %q", got, want)
	}
}

func TestExtendedLocalAndUNCPaths(t *testing.T) {
	local, err := Extended(filepath.Join(t.TempDir(), "nested", "file"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(local, `\\?\`) || strings.HasPrefix(local, `\\?\UNC\`) {
		t.Fatalf("local extended path = %q", local)
	}
	unc, err := Extended(`\\server\share\folder\file`)
	if err != nil {
		t.Fatal(err)
	}
	if unc != `\\?\UNC\server\share\folder\file` {
		t.Fatalf("UNC extended path = %q", unc)
	}
	if repeated, err := Extended(local); err != nil || repeated != local {
		t.Fatalf("idempotent extension = %q, %v", repeated, err)
	}
}

func TestExtendedRejectsEmptyAndNUL(t *testing.T) {
	for _, path := range []string{
		"",
		"bad\x00path",
		`\\.\PhysicalDrive0`,
		`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1`,
		`\\?\UNC\server`,
	} {
		if _, err := Extended(path); err == nil {
			t.Fatalf("Extended(%q) succeeded", path)
		}
	}
}

func TestRejectReparseChainAllowsOrdinaryAndMissingLeafPaths(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "existing.txt")
	if err := os.WriteFile(existing, []byte("fixture"), 0o600); err != nil {
		t.Fatalf("write existing file: %v", err)
	}
	for _, path := range []string{
		existing,
		filepath.Join(root, "missing", "leaf.txt"),
	} {
		if err := RejectReparseChain(path); err != nil {
			t.Fatalf("RejectReparseChain(%q): %v", path, err)
		}
	}
}

func TestRejectReparseChainChecksRootDownAndStopsAtFirstBarrier(t *testing.T) {
	leaf := filepath.Join(t.TempDir(), "parent", "child", "leaf.txt")
	var reverse []string
	for current := leaf; ; current = filepath.Dir(current) {
		reverse = append(reverse, current)
		if filepath.Dir(current) == current {
			break
		}
	}
	chain := make([]string, len(reverse))
	for i := range reverse {
		chain[i] = reverse[len(reverse)-1-i]
	}
	barrier := filepath.Dir(filepath.Dir(leaf))
	var beforeBarrier []string
	for _, element := range chain {
		beforeBarrier = append(beforeBarrier, element)
		if element == barrier {
			break
		}
	}

	for _, tc := range []struct {
		name        string
		attributes  uint32
		readErr     error
		wantTouched []string
		wantErr     error
		wantText    string
	}{
		{name: "ordinary", wantTouched: chain},
		{name: "reparse", attributes: windows.FILE_ATTRIBUTE_REPARSE_POINT, wantTouched: beforeBarrier,
			wantText: "reparse point in path: " + barrier},
		{name: "missing file", readErr: fmt.Errorf("missing: %w", windows.ERROR_FILE_NOT_FOUND), wantTouched: beforeBarrier},
		{name: "missing path", readErr: fmt.Errorf("missing: %w", windows.ERROR_PATH_NOT_FOUND), wantTouched: beforeBarrier},
		{name: "access denied", readErr: fmt.Errorf("denied: %w", windows.ERROR_ACCESS_DENIED),
			wantTouched: beforeBarrier, wantErr: windows.ERROR_ACCESS_DENIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := windowsPathAttributes
			t.Cleanup(func() { windowsPathAttributes = previous })
			var touched []string
			windowsPathAttributes = func(path string) (uint32, error) {
				touched = append(touched, path)
				if path == barrier && tc.name != "ordinary" {
					return tc.attributes, tc.readErr
				}
				return 0, nil
			}
			err := RejectReparseChain(leaf)
			if !reflect.DeepEqual(touched, tc.wantTouched) {
				t.Fatalf("attribute read order = %q, want %q", touched, tc.wantTouched)
			}
			if tc.wantText != "" {
				if err == nil || err.Error() != tc.wantText {
					t.Fatalf("refusal = %v, want %q", err, tc.wantText)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestRejectNameSurrogateChainKeepsBenignReparsePoints(t *testing.T) {
	root := t.TempDir()
	placeholder := filepath.Join(root, "placeholder")
	leaf := filepath.Join(placeholder, "child")
	oldAttributes := windowsPathAttributes
	oldSurrogate := windowsPathNameSurrogate
	t.Cleanup(func() {
		windowsPathAttributes = oldAttributes
		windowsPathNameSurrogate = oldSurrogate
	})
	windowsPathAttributes = func(path string) (uint32, error) {
		if path == placeholder {
			return windows.FILE_ATTRIBUTE_REPARSE_POINT, nil
		}
		return 0, nil
	}
	for _, tc := range []struct {
		name      string
		surrogate bool
		readErr   error
		wantErr   bool
	}{
		{name: "cloud placeholder"},
		{name: "junction", surrogate: true, wantErr: true},
		{name: "unreadable tag", readErr: windows.ERROR_ACCESS_DENIED, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			windowsPathNameSurrogate = func(path string) (bool, error) {
				if path != placeholder {
					t.Fatalf("tag read at %q, want %q", path, placeholder)
				}
				return tc.surrogate, tc.readErr
			}
			err := RejectNameSurrogateChain(leaf)
			if (err != nil) != tc.wantErr {
				t.Fatalf("name surrogate result = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

func TestWindowsPathNameSurrogateReadsJunctionTag(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "junction")
	if output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create junction: %v: %s", err, output)
	}
	blocked, err := windowsPathNameSurrogate(link)
	if err != nil || !blocked {
		t.Fatalf("junction tag: blocked=%v error=%v", blocked, err)
	}
	if err := RejectNameSurrogateChain(filepath.Join(link, "missing")); err == nil {
		t.Fatal("junction ancestor was accepted")
	}
	if blocked, err := windowsPathNameSurrogate(target); err == nil || blocked {
		t.Fatalf("ordinary directory tag: blocked=%v error=%v", blocked, err)
	}
}

func TestRejectReparseChainRejectsSymlinkPaths(t *testing.T) {
	t.Run("leaf file", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target.txt")
		if err := os.WriteFile(target, []byte("fixture"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		link := filepath.Join(root, "link.txt")
		requireWinpathSymlink(t, target, link)
		if err := RejectReparseChain(link); err == nil {
			t.Fatal("leaf file symlink was accepted")
		}
	})

	t.Run("parent with existing descendant", func(t *testing.T) {
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "child.txt"), []byte("fixture"), 0o600); err != nil {
			t.Fatalf("write target child: %v", err)
		}
		link := filepath.Join(t.TempDir(), "link")
		requireWinpathSymlink(t, target, link)
		if err := RejectReparseChain(filepath.Join(link, "child.txt")); err == nil {
			t.Fatal("symlink parent with existing descendant was accepted")
		}
	})

	t.Run("parent with missing descendant", func(t *testing.T) {
		target := t.TempDir()
		link := filepath.Join(t.TempDir(), "link")
		requireWinpathSymlink(t, target, link)
		if err := RejectReparseChain(filepath.Join(link, "missing", "child.txt")); err == nil {
			t.Fatal("symlink parent with missing descendant was accepted")
		}
	})
}

func TestRejectReparseChainRejectsJunction(t *testing.T) {
	root := t.TempDir()
	target := t.TempDir()
	junction := filepath.Join(root, "junction")
	output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", junction, target).CombinedOutput()
	if err != nil {
		t.Skipf("junction creation unavailable: %v: %s", err, output)
	}
	t.Cleanup(func() {
		if err := os.Remove(junction); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove junction: %v", err)
		}
	})
	if err := RejectReparseChain(filepath.Join(junction, "missing", "leaf.txt")); err == nil {
		t.Fatal("junction was accepted")
	}
}

func TestRejectReparseChainRefusesJunctionBeforeExistingDescendant(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.Mkdir(filepath.Join(target, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "child", "leaf.txt"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(real, "mid")
	output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", junction, target).CombinedOutput()
	if err != nil {
		t.Skipf("junction creation unavailable: %v: %s", err, output)
	}
	t.Cleanup(func() {
		if err := os.Remove(junction); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove junction: %v", err)
		}
	})
	leaf := filepath.Join(junction, "child", "leaf.txt")
	if err := RejectReparseChain(leaf); err == nil || err.Error() != "reparse point in path: "+junction {
		t.Fatalf("existing descendant through junction = %v, want junction refusal", err)
	}
}

func requireWinpathSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
}
