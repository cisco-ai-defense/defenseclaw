// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rgTestShellPath(path string) string {
	return "'" + strings.ReplaceAll(filepath.ToSlash(path), "'", "'\\''") + "'"
}

func TestRgFilenameListingDoesNotReadCredentialContent(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	credentialFolder := filepath.Join(home, ".aws")
	if err := os.MkdirAll(credentialFolder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credentialFolder, "credentials"), []byte("fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listing := "rg --hidden --files " + rgTestShellPath(credentialFolder)
	for _, tc := range []struct {
		name    string
		command string
		read    bool
	}{
		{"filename listing of credential folder", listing, false},
		{"filename listing through a pipeline", listing + " " + rgTestShellPath(home) + " | rg config | head -20", false},
		{"filename listing through an exact wrapper", "env X=1 " + listing, false},
		{"configuration can change a listing", "RIPGREP_CONFIG_PATH=" + rgTestShellPath(filepath.Join(credentialFolder, "credentials")) + " " + listing, true},
		{"content search in credential folder", "rg --hidden pattern " + rgTestShellPath(credentialFolder), true},
		{"content search listing matching filenames", "rg --hidden --files-with-matches pattern " + rgTestShellPath(credentialFolder), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Command: tc.command, CWD: home, ActiveHome: home})
			if got := facts.HasCredentialPathReads(); got != tc.read {
				t.Errorf("credential content read = %t, want %t", got, tc.read)
			}
		})
	}
}

func TestRgFilenameListingDoesNotReadFolderContents(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command string
		want          bool
	}{
		{"plain listing", "rg --files /home/u/.aws", false},
		{"listing with pipeline", "rg --files /home/u/.aws 2>/dev/null | rg credentials", false},
		{"content search", "rg pattern /home/u/.aws", true},
		{"matching files", "rg --files-with-matches pattern /home/u/.aws", true},
		{"configured listing", "RIPGREP_CONFIG_PATH=/tmp/rg.conf rg --files /home/u/.aws", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := Analyze(Input{Command: tc.command, CWD: "/home/u"})
			if len(facts.Commands) == 0 {
				t.Fatal("no command facts")
			}
			if got := ReadsFolderContent(facts.Commands[0]); got != tc.want {
				t.Errorf("folder content read = %t, want %t", got, tc.want)
			}
		})
	}
}
