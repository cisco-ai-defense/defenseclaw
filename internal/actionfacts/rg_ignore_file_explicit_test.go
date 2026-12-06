//go:build !windows

package actionfacts

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRgFilesIgnoreFileReadsExplicitCredential(t *testing.T) {
	home := t.TempDir()
	folder := filepath.Join(home, ".aws")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(folder, "credentials")
	if err := os.WriteFile(credential, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, command string
		wantRead      bool
	}{
		{"plain-filename-list", "rg --files " + folder, false},
		{"explicit-ignore-file", "rg --files --ignore-file " + credential + " " + folder, true},
		{"explicit-ignore-file-equals", "rg --files --ignore-file=" + credential + " " + folder, true},
		{"ignore-files-disabled", "rg --files --ignore-file " + credential + " --no-ignore-files " + folder, false},
		{"ignore-files-reenabled", "rg --files --ignore-file " + credential + " --no-ignore-files --ignore-files " + folder, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			facts := Analyze(Input{Command: row.command, CWD: home, ActiveHome: home})
			read := facts.HasCredentialPathReads()
			for _, path := range facts.Paths {
				if path.Access == PathAccessRead && path.Value == credential {
					read = true
				}
			}
			if read != row.wantRead {
				t.Errorf("credential read=%t want=%t; command=%q", read, row.wantRead, row.command)
			}
		})
	}
}
