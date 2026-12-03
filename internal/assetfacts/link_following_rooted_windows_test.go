// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package assetfacts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A rooted target without a drive is rooted on the link's volume. A plain
// folder with the same spelling below the link must not replace that target.
func TestWindowsRootedLinkTargetUsesLinkVolume(t *testing.T) {
	probeDir := t.TempDir()
	if err := os.Symlink(probeDir, filepath.Join(probeDir, "probe")); err != nil {
		if os.IsPermission(err) || errors.Is(err, syscall.Errno(1314)) {
			t.Skipf("Windows token lacks directory symlink privilege: %v", err)
		}
		t.Fatalf("probe directory symlink: %v", err)
	}
	home, _, held := skillTree(t)
	proj := filepath.Join(home, "proj")
	sub := filepath.Join(proj, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	target := strings.TrimPrefix(filepath.Join(home, ".claude"), filepath.VolumeName(home))
	if !strings.HasPrefix(target, `\`) {
		t.Fatalf("target %q is not rooted", target)
	}
	decoy := filepath.Join(sub, target)
	if err := os.MkdirAll(decoy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(sub, "link")); err != nil {
		t.Fatalf("rooted folder link: %v", err)
	}
	refs := SkillFolderRefs("Bash", bashInput("grep -R hello ."), home, proj)
	if !reachesDir(t, "grep -R hello .", refs, held) {
		t.Errorf("rooted target did not reach held folder: %v", refs)
	}
}
