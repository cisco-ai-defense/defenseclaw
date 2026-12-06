//go:build !windows

package actionfacts

import (
	"context"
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

func TestRgIgnoreFilePrivateReadWithoutPublicProjection(t *testing.T) {
	home := t.TempDir()
	credential := filepath.Join(home, ".aws", "credentials")
	if err := os.MkdirAll(filepath.Dir(credential), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credential, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, command string
		want          bool
	}{
		{"explicit", "rg --files --ignore-file " + credential + " .", true},
		{"disabled", "rg --files --ignore-file " + credential + " --no-ignore-files .", false},
		{"plain", "rg --files .", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			out := parsePOSIX(row.command, 1, 0)
			classifyOutput(&out)
			record := resolveCredentialPathReadsWithin(
				NewCredentialWalkBudget(context.Background()), defaultCredentialPathLimits,
				out.credentialWords, home, home, out.commands, nil,
			)
			got := record != nil && len(record.reads) > 0
			if got != row.want {
				t.Errorf("private read=%t want=%t record=%+v", got, row.want, record)
			}
		})
	}
}

func TestRgIgnoreFileEqualsTildeStaysRelative(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	for _, dir := range []string{filepath.Join(home, ".aws"), filepath.Join(cwd, "~", ".aws")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	command := "rg --files --ignore-file=~/.aws/credentials ."
	facts := Analyze(Input{Command: command, CWD: cwd, ActiveHome: home})
	found := false
	for _, path := range facts.Paths {
		if path.Access == PathAccessRead && path.Value == "./~/.aws/credentials" {
			found = true
		}
	}
	if !found {
		t.Errorf("literal option path not preserved: %+v", facts.Paths)
	}
}
